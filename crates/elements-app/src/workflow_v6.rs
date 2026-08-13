//! Bounded, transport-independent Specification 6 architecture workflows.
//!
//! This module is intentionally a projection layer. It reads the retained v6
//! assertion, observation, correspondence, reconciliation, and registry
//! records supplied by its caller. It never writes a sidecar, claims external
//! provider authority, or treats a proposal preview as accepted architecture.

use std::collections::{BTreeMap, BTreeSet};

use elements_core::{
    change_ledger::ElementChangeLedger,
    planned_assertions::{
        AssertionTransition, RetainedAssertions, ReviewAttribution, RevisionAttribution,
    },
    reconciliation_v6::{ReconciliationRun, ReconciliationService},
    semantic_graph::{SemanticGraph, core_lenses},
};
use elements_schema::{
    AcceptedIntentCoverage, ApplicabilityContext, AssertionEndpoint, AssertionLifecycle,
    AssertionStrength, ContentWitness, CorrespondenceRevision, ElementChangeLedgerRecord,
    IntentScaffoldApplicability, IntentScaffoldCorrespondenceEvidence, IntentScaffoldCoverageInput,
    IntentScaffoldCoveragePolicy, IntentScaffoldEvidenceState, IntentScaffoldExpectation,
    IntentScaffoldObservationCoverage, IntentScaffoldObservationState, LensDefinition,
    ObservationCoverageRecord, ObservedElementRecord, ObservedRelationshipRecord, PlacementMatch,
    PlannedArchitectureAssertion, PlannedAssertionTarget, PlannedCorrespondenceConflict,
    PlannedCorrespondenceConflictKind, PlannedCorrespondenceResolution,
    PlannedCorrespondenceRevision, ReconciliationAspect, ReconciliationRecord, ReconciliationState,
    RelationshipMatch, RelationshipTypeDefinition, ScaffoldCoverageExclusion, ScaffoldCoverageUnit,
    SnapshotWitness, V6Identity, V6Provenance, V6Record, V6ValidationCode,
    current_correspondence_revision_ids, validate_v6_records,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{ErrorKind, MachineError};

/// Version of the transport-independent workflow request and response contract.
pub const WORKFLOW_SCHEMA_VERSION: &str = "elements.workflow/2.0";
/// Maximum records returned by one workflow page.
pub const MAX_WORKFLOW_PAGE_SIZE: usize = 1024;
/// Maximum serialized item bytes accepted by one workflow page.
pub const MAX_WORKFLOW_PAGE_BYTES: usize = 256 * 1024;
/// Maximum approximate tokens accepted by one workflow page.
pub const MAX_WORKFLOW_PAGE_TOKENS: usize = 64 * 1024;
/// Semantic contract implemented by the single authoritative v6 evaluator.
pub const V6_ARCHITECTURE_EVALUATOR_VERSION: &str = "elements.v6_architecture_evaluator/1.0";

/// Caller-owned future policy boundary for the advisory coverage report.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct IntentScaffoldCoveragePolicyProjection {
    pub policy: IntentScaffoldCoveragePolicy,
    pub report: elements_schema::IntentScaffoldCoverageReport,
    pub hard_gate: bool,
    pub command_success: bool,
}

/// Project coverage without allowing policy to leak into the evaluator.
///
/// `warn` and `strict` are reserved adapter modes. Until a caller explicitly
/// implements policy, all three modes remain successful and non-gating.
#[must_use]
pub fn project_intent_scaffold_coverage_policy(
    policy: IntentScaffoldCoveragePolicy,
    report: elements_schema::IntentScaffoldCoverageReport,
) -> IntentScaffoldCoveragePolicyProjection {
    IntentScaffoldCoveragePolicyProjection {
        policy,
        report,
        hard_gate: false,
        command_success: true,
    }
}

/// Stable workflow identities advertised through capability discovery.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkflowOperation {
    ProposeArchitecture,
    ReviewArchitectureProposal,
    Reconcile,
    ExplainViolation,
    ShowLens,
}

impl WorkflowOperation {
    const fn as_str(self) -> &'static str {
        match self {
            Self::ProposeArchitecture => "propose_architecture",
            Self::ReviewArchitectureProposal => "review_architecture_proposal",
            Self::Reconcile => "reconcile",
            Self::ExplainViolation => "explain_violation",
            Self::ShowLens => "show_lens",
        }
    }
}

/// Agent-oriented views over the same retained record set.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkflowRole {
    Planner,
    #[default]
    Implementer,
    Reviewer,
    Repair,
}

/// Concise output hides graph machinery; expert output retains exact evidence.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkflowDetail {
    #[default]
    Concise,
    Expert,
}

/// Deterministic item, byte, and token bounds plus an opaque continuation.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowPageRequest {
    #[serde(default)]
    pub continuation: Option<String>,
    pub limit: usize,
    pub max_bytes: usize,
    pub max_tokens: usize,
}

impl Default for WorkflowPageRequest {
    fn default() -> Self {
        Self {
            continuation: None,
            limit: MAX_WORKFLOW_PAGE_SIZE,
            max_bytes: MAX_WORKFLOW_PAGE_BYTES,
            max_tokens: MAX_WORKFLOW_PAGE_TOKENS,
        }
    }
}

/// Attributable, preview-only review decision.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewPreviewRequest {
    pub decision: ReviewDecision,
    pub revision_id: V6Identity,
    pub recorded_at: V6Identity,
    pub provenance: V6Provenance,
    pub actor: V6Identity,
    pub authority_witness: ContentWitness,
    pub rationale: V6Identity,
}

/// Review transitions supported by the workflow preview.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewDecision {
    Accept,
    Reject,
    Defer,
}

/// Versioned structured input for every v6 workflow.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct WorkflowRequest {
    pub schema_version: String,
    #[serde(default)]
    pub role: WorkflowRole,
    #[serde(default)]
    pub detail: WorkflowDetail,
    #[serde(default)]
    pub page: WorkflowPageRequest,
    #[serde(flatten)]
    pub operation: WorkflowOperationRequest,
}

/// Operation-specific workflow inputs.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
#[allow(clippy::large_enum_variant)] // wire variants retain their strict typed payloads
pub enum WorkflowOperationRequest {
    ProposeArchitecture {
        proposal: PlannedArchitectureAssertion,
    },
    ReviewArchitectureProposal {
        assertion_id: String,
        /// Digest returned by `propose_architecture` for the exact reviewed bytes.
        expected_preview_digest: String,
        review: ReviewPreviewRequest,
    },
    Reconcile {
        applicability: ApplicabilityContext,
        snapshot: SnapshotWitness,
        producer_version: V6Identity,
        evaluated_at: V6Identity,
    },
    ExplainViolation {
        reconciliation_revision_id: String,
    },
    ShowLens {
        lens_id: String,
    },
}

impl WorkflowOperationRequest {
    const fn operation(&self) -> WorkflowOperation {
        match self {
            Self::ProposeArchitecture { .. } => WorkflowOperation::ProposeArchitecture,
            Self::ReviewArchitectureProposal { .. } => {
                WorkflowOperation::ReviewArchitectureProposal
            }
            Self::Reconcile { .. } => WorkflowOperation::Reconcile,
            Self::ExplainViolation { .. } => WorkflowOperation::ExplainViolation,
            Self::ShowLens { .. } => WorkflowOperation::ShowLens,
        }
    }
}

/// One discoverable workflow capability.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkflowCapability {
    pub operation: WorkflowOperation,
    pub contract_version: &'static str,
    pub read_only: bool,
    pub retry_safe_preview: bool,
    pub supports_continuation: bool,
    pub roles: Vec<WorkflowRole>,
}

/// Capability document suitable for any transport.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkflowCapabilities {
    pub schema_version: &'static str,
    pub provider: &'static str,
    pub authority: &'static str,
    pub capabilities: Vec<WorkflowCapability>,
}

/// Returns all Specification 6 workflows in stable identity order.
#[must_use]
pub fn capabilities() -> WorkflowCapabilities {
    let roles = vec![
        WorkflowRole::Planner,
        WorkflowRole::Implementer,
        WorkflowRole::Reviewer,
        WorkflowRole::Repair,
    ];
    let capabilities = [
        WorkflowOperation::ProposeArchitecture,
        WorkflowOperation::ReviewArchitectureProposal,
        WorkflowOperation::Reconcile,
        WorkflowOperation::ExplainViolation,
        WorkflowOperation::ShowLens,
    ]
    .into_iter()
    .map(|operation| WorkflowCapability {
        operation,
        contract_version: WORKFLOW_SCHEMA_VERSION,
        read_only: true,
        retry_safe_preview: matches!(
            operation,
            WorkflowOperation::ProposeArchitecture | WorkflowOperation::ReviewArchitectureProposal
        ),
        supports_continuation: true,
        roles: roles.clone(),
    })
    .collect();
    WorkflowCapabilities {
        schema_version: elements_schema::V6_CAPABILITIES_SCHEMA_VERSION,
        provider: "elements",
        authority: "elements_architecture_records_only",
        capabilities,
    }
}

/// Explicit authority boundary for one response.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkflowAuthority {
    pub provider: &'static str,
    pub authoritative_record_families: Vec<&'static str>,
    /// Record families that explain implementation causality but never supply
    /// architecture evidence or cross-provider lifecycle conclusions.
    pub causal_metadata_record_families: Vec<&'static str>,
    pub unsupported_authority_claims: Vec<&'static str>,
}

/// Freshness status derived only from witnessed retained inputs.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkflowFreshness {
    Current,
    Stale,
    Indeterminate,
    Incompatible,
}

/// Freshness label with exact source witnesses.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkflowFreshnessReport {
    pub status: WorkflowFreshness,
    pub snapshot_ids: Vec<String>,
    pub snapshot_witnesses: Vec<String>,
}

/// Role selection disclosed to consumers rather than implied by omissions.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RoleProjection {
    pub role: WorkflowRole,
    pub emphasizes: Vec<&'static str>,
    pub does_not_claim: Vec<&'static str>,
}

/// One omission made to meet a bound or detail-level policy.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkflowOmission {
    pub reason: &'static str,
    pub record_type: &'static str,
    pub count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub follow_up: Option<String>,
}

/// Exact acquisition trace retained in expert responses.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RetrievalTrace {
    pub record_type: &'static str,
    pub record_id: String,
    pub revision_id: String,
    pub content_witness: String,
}

/// Stable page metadata. Budgets cover the complete serialized response envelope.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkflowPage {
    pub offset: usize,
    pub returned: usize,
    pub total: usize,
    pub returned_bytes: usize,
    pub approximate_tokens: usize,
    pub has_more: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub continuation: Option<String>,
}

/// Exact reference to an authoritative planned assertion.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AssertionReference {
    pub assertion_id: String,
    pub revision_id: String,
    pub content_witness: String,
    pub rationale: String,
}

/// Review-safe architecture proposal preview.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ArchitectureProposalPreview {
    pub proposal: PlannedArchitectureAssertion,
    pub preview_digest: String,
    pub authoritative: bool,
    pub would_be_normative_if_applied: bool,
    pub mutates_authoritative_records: bool,
    pub validation_issues: Vec<elements_schema::V6ValidationIssue>,
}

/// Generated reconciliation plus its explicit gate classification.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReconciliationProjection {
    pub record: ReconciliationRecord,
    pub hard_gate: bool,
    pub freshness_witnesses: Vec<String>,
    pub analyzer_witnesses: Vec<String>,
}

/// Answer-bearing reconciliation row used by the default concise projection.
/// Snapshot, applicability, producer, and input witnesses are hoisted to the
/// response context; complete record evidence remains available in expert mode.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ConciseReconciliationProjection {
    pub reconciliation_revision_id: V6Identity,
    pub planned_assertion_revision_id: V6Identity,
    pub aspect: ReconciliationAspect,
    pub state: ReconciliationState,
    pub subcode: V6Identity,
    pub hard_gate: bool,
}

impl ConciseReconciliationProjection {
    fn from_outcome(outcome: &elements_core::reconciliation_v6::ReconciliationOutcome) -> Self {
        let record = &outcome.record;
        Self {
            reconciliation_revision_id: record.revision_id.clone(),
            planned_assertion_revision_id: record.planned_assertion_revision_id.clone(),
            aspect: record.aspect,
            state: record.state,
            subcode: record.subcode.clone(),
            hard_gate: outcome.hard_gate,
        }
    }
}

/// Page-constant inputs for a reconciliation response.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReconciliationContext {
    pub applicability: ApplicabilityContext,
    pub snapshot: SnapshotWitness,
    pub producer_version: V6Identity,
    pub evaluated_at: V6Identity,
}

/// Kind of concise architecture presentation row.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchitecturePresentationKind {
    PlannedConstituent,
    PlannedConstraint,
    UnplannedConstituent,
    LevelSkipEllipsis,
}

/// Explicit relationship constraint carried by a concise row.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchitectureRelationshipConstraint {
    Required,
    Prohibited,
    Unconstrained,
    NotApplicable,
}

/// Evidence interpretation that does not collapse open-world uncertainty.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchitectureEvidenceState {
    ConfirmedPresent,
    ConfirmedAbsence,
    Missing,
    Indeterminate,
    Ambiguous,
    Stale,
    NotApplicable,
    NotEvaluated,
    Superseded,
}

/// Exact retained record backing one concise conformance label.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ArchitectureConformanceProjection {
    pub aspect: ReconciliationAspect,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<ReconciliationState>,
    pub evidence_state: ArchitectureEvidenceState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reconciliation_revision_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_witness: Option<String>,
}

/// Exact observed record linked to a concise constituent row.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ArchitectureObservedReference {
    pub element_id: String,
    pub revision_id: String,
    pub content_witness: String,
}

/// Bounded default architecture view. Rows are projections, never graph records.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ArchitectureProjectionRow {
    pub id: String,
    pub presentation_kind: ArchitecturePresentationKind,
    /// True only for an ellipsis rendered between retained level-skipping endpoints.
    pub presentation_only: bool,
    pub display_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub descendant_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assertion: Option<AssertionReference>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed: Option<ArchitectureObservedReference>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lifecycle: Option<AssertionLifecycle>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_kind: Option<&'static str>,
    pub normative: bool,
    pub applicability: &'static str,
    pub relationship_constraint: ArchitectureRelationshipConstraint,
    pub direct_conformance: ArchitectureConformanceProjection,
    pub aggregate_conformance: ArchitectureConformanceProjection,
    pub source_witnesses: Vec<String>,
}

/// Whether a projected row belongs to the active root-relative set. Invalid
/// authorities deliberately return true here so callers can expose their
/// rows for inspection beside the typed nonconformant profile.
#[must_use]
pub fn rooted_projection_row_is_visible(
    row: &ArchitectureProjectionRow,
    report: &elements_core::intent_set::RootedIntentSetReport,
) -> bool {
    if !report.valid {
        return true;
    }
    let closure = report
        .node_closure
        .iter()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    match row.presentation_kind {
        ArchitecturePresentationKind::PlannedConstituent => row
            .assertion
            .as_ref()
            .is_some_and(|assertion| closure.contains(assertion.assertion_id.as_str())),
        ArchitecturePresentationKind::PlannedConstraint
        | ArchitecturePresentationKind::LevelSkipEllipsis => row
            .parent_id
            .as_deref()
            .is_some_and(|parent| closure.contains(parent)),
        ArchitecturePresentationKind::UnplannedConstituent => true,
    }
}

/// Bounded workflow result entries. Variants preserve authoritative record types.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum WorkflowItem {
    ArchitectureProjection(ArchitectureProjectionRow),
    ConciseReconciliationProjection(ConciseReconciliationProjection),
    PlannedAssertion(PlannedArchitectureAssertion),
    RelationshipDefinition(RelationshipTypeDefinition),
    LensDefinition(LensDefinition),
    ObservedElement(ObservedElementRecord),
    ObservedRelationship(ObservedRelationshipRecord),
    Coverage(ObservationCoverageRecord),
    Correspondence(CorrespondenceRevision),
    Reconciliation(ReconciliationRecord),
    ReconciliationProjection(ReconciliationProjection),
    PlannedCorrespondenceResolution(PlannedCorrespondenceResolution),
    ElementChange(ElementChangeLedgerRecord),
    ArchitectureProposalPreview(ArchitectureProposalPreview),
    Explanation(String),
}

/// Versioned bounded output shared by all transports.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct WorkflowResponse {
    pub schema_version: &'static str,
    pub operation: WorkflowOperation,
    pub role_projection: RoleProjection,
    pub authority: WorkflowAuthority,
    pub freshness: WorkflowFreshnessReport,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reconciliation_context: Option<ReconciliationContext>,
    /// Always present for ordinary reconcile, including concise projections.
    /// Findings are bounded in the core report and do not affect hard gates.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub intent_scaffold_coverage: Option<elements_schema::IntentScaffoldCoverageReport>,
    pub source_content_witness: String,
    pub items: Vec<WorkflowItem>,
    pub omissions: Vec<WorkflowOmission>,
    pub retrieval_trace: Vec<RetrievalTrace>,
    pub page: WorkflowPage,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preview_digest: Option<String>,
}

/// Authoritative inputs composed by the workflow layer without copying authority.
#[derive(Clone, Copy, Debug)]
pub struct WorkflowDataset<'a> {
    pub v6_records: &'a [V6Record],
    pub change_records: &'a [ElementChangeLedgerRecord],
}

/// The v6 workflow authority plus the separately retained v7 correspondence
/// revisions used by the unified ordinary reconcile surface.
#[derive(Clone, Copy, Debug)]
pub struct UnifiedWorkflowDataset<'a> {
    pub v6: WorkflowDataset<'a>,
    pub planned_correspondences: &'a [PlannedCorrespondenceRevision],
}

impl<'a> WorkflowDataset<'a> {
    /// Builds a record-only dataset when no change ledger is available.
    #[must_use]
    pub const fn records_only(v6_records: &'a [V6Record]) -> Self {
        Self {
            v6_records,
            change_records: &[],
        }
    }
}

/// The single validated evaluator for retained v6 plan, node,
/// reconciliation, and explanation projections.
///
/// The evaluator accepts only native [`V6Record`] inputs. Retained v5 bytes
/// remain migration/recovery evidence and therefore cannot produce a second
/// current interpretation through this API.
pub struct V6ArchitectureEvaluator<'a> {
    dataset: WorkflowDataset<'a>,
    source_content_witness: String,
}

impl<'a> V6ArchitectureEvaluator<'a> {
    /// Validates one authoritative dataset and prepares deterministic queries.
    ///
    /// # Errors
    /// Rejects malformed v6 histories or invalid immutable change-ledger replay.
    pub fn new(dataset: WorkflowDataset<'a>) -> Result<Self, MachineError> {
        validate_records(dataset.v6_records)?;
        ElementChangeLedger::replay(dataset.change_records.iter().cloned())
            .map_err(|error| invalid(format!("invalid authoritative change records: {error}")))?;
        let source_content_witness = source_witness(dataset.v6_records, dataset.change_records)?;
        Ok(Self {
            dataset,
            source_content_witness,
        })
    }

    /// Returns the exact source-set witness shared by every evaluator projection.
    #[must_use]
    pub fn source_content_witness(&self) -> &str {
        &self.source_content_witness
    }

    /// Returns the typed active intent-set profile used by architecture
    /// projections. An omitted applicability context is deliberate inspection
    /// mode; it does not turn a rootless or malformed authority into a valid
    /// flat hierarchy.
    ///
    /// # Panics
    ///
    /// Panics only if the evaluator's already-validated v6 records cannot be
    /// reconstructed as retained assertion histories.
    #[must_use]
    pub fn rooted_intent_set_report(
        &self,
        applicability: Option<&ApplicabilityContext>,
    ) -> elements_core::intent_set::RootedIntentSetReport {
        let assertions = self
            .dataset
            .v6_records
            .iter()
            .filter_map(|record| match record {
                V6Record::PlannedAssertion(value) => Some(value.clone()),
                _ => None,
            })
            .collect::<Vec<_>>();
        let retained = RetainedAssertions::try_from_records(assertions)
            .expect("validated v6 records form retained assertion histories");
        applicability.map_or_else(
            || elements_core::intent_set::analyze_rooted_intent_set_unscoped(&retained),
            |context| elements_core::intent_set::analyze_rooted_intent_set(&retained, context),
        )
    }

    /// Projects current retained assertions for the `plan` surface.
    ///
    /// Stable assertion identities, exact revision identities, lifecycle, and
    /// content witnesses remain present in each returned native record.
    #[must_use]
    pub fn plan(
        &self,
        assertion_ids: &[String],
        applicability: Option<&ApplicabilityContext>,
    ) -> Vec<WorkflowItem> {
        let selected = assertion_ids
            .iter()
            .map(String::as_str)
            .collect::<BTreeSet<_>>();
        current_assertions(self.dataset.v6_records)
            .into_iter()
            .filter(|assertion| {
                (selected.is_empty()
                    || selected.contains(assertion.assertion_id.as_str())
                    || selected.contains(assertion.id.as_str()))
                    && applicability.is_none_or(|context| {
                        applicability_match(&assertion.applicability, context)
                            != ApplicabilityMatch::Incompatible
                    })
            })
            .cloned()
            .map(WorkflowItem::PlannedAssertion)
            .collect()
    }

    /// Projects the concise planned/observed architecture rows used by `node`.
    #[must_use]
    pub fn node(
        &self,
        focus_element_ids: &[String],
        applicability: Option<&ApplicabilityContext>,
    ) -> Vec<WorkflowItem> {
        let mut items = architecture_projection_items(
            self.dataset.v6_records,
            focus_element_ids,
            applicability,
        );
        items.sort_by_key(item_sort_key);
        items
    }

    /// Evaluates current retained assertions against one exact observed snapshot.
    ///
    /// # Errors
    /// Returns the native reconciliation service's validation failures.
    pub fn reconcile(
        &self,
        applicability: &ApplicabilityContext,
        snapshot: &SnapshotWitness,
        producer_version: &V6Identity,
        evaluated_at: &V6Identity,
    ) -> Result<Vec<WorkflowItem>, MachineError> {
        let mut items = reconcile_items(
            self.dataset.v6_records,
            applicability,
            snapshot,
            producer_version,
            evaluated_at,
            WorkflowDetail::Expert,
        )?;
        items.sort_by_key(item_sort_key);
        Ok(items)
    }

    /// Explains one exact retained reconciliation revision using the same
    /// records and semantics as [`Self::reconcile`].
    ///
    /// # Errors
    /// Returns `not_found` for an unknown reconciliation revision.
    pub fn explain(
        &self,
        reconciliation_revision_id: &str,
        detail: WorkflowDetail,
    ) -> Result<Vec<WorkflowItem>, MachineError> {
        let mut items = explanation_items(
            self.dataset.v6_records,
            self.dataset.change_records,
            reconciliation_revision_id,
            detail,
        )?;
        items.sort_by_key(item_sort_key);
        Ok(items)
    }
}

/// Executes one deterministic, read-only workflow over authoritative v6 records.
///
/// # Errors
///
/// Returns typed errors for unsupported versions, malformed records, invalid
/// bounds, stale continuations, oversized proposed changes, and missing targets.
#[allow(clippy::too_many_lines)]
pub fn execute(
    records: &[V6Record],
    request: &WorkflowRequest,
) -> Result<WorkflowResponse, MachineError> {
    execute_dataset(WorkflowDataset::records_only(records), request)
}

/// Executes over the v6 architecture authority plus optional immutable change records.
///
/// # Errors
///
/// Returns the same typed errors as [`execute`], and rejects invalid change-ledger replay.
#[allow(clippy::too_many_lines)]
pub fn execute_dataset(
    dataset: WorkflowDataset<'_>,
    request: &WorkflowRequest,
) -> Result<WorkflowResponse, MachineError> {
    execute_dataset_with_planned(dataset, &[], request)
}

/// Executes the ordinary workflow while also projecting accepted retained v7
/// planned-correspondence revisions. Resolution remains ephemeral.
///
/// # Errors
///
/// Returns the same typed errors as [`execute`], including invalid records,
/// bounds, stale continuations, and malformed planned correspondence.
pub fn execute_unified_dataset(
    dataset: UnifiedWorkflowDataset<'_>,
    request: &WorkflowRequest,
) -> Result<WorkflowResponse, MachineError> {
    execute_dataset_with_planned(dataset.v6, dataset.planned_correspondences, request)
}

#[allow(clippy::too_many_lines)]
fn execute_dataset_with_planned(
    dataset: WorkflowDataset<'_>,
    planned_correspondences: &[PlannedCorrespondenceRevision],
    request: &WorkflowRequest,
) -> Result<WorkflowResponse, MachineError> {
    validate_request(request)?;
    let evaluator = V6ArchitectureEvaluator::new(dataset)?;
    let records = dataset.v6_records;
    let operation = request.operation.operation();
    let source_content_witness = unified_source_content_witness(
        evaluator.source_content_witness(),
        planned_correspondences,
    )?;
    let mut omissions = Vec::new();
    let mut preview_digest = None;
    let mut items = match &request.operation {
        WorkflowOperationRequest::ProposeArchitecture { proposal } => {
            let preview = proposal_preview(proposal)?;
            preview_digest = Some(preview.preview_digest.clone());
            vec![WorkflowItem::ArchitectureProposalPreview(preview)]
        }
        WorkflowOperationRequest::ReviewArchitectureProposal {
            assertion_id,
            expected_preview_digest,
            review,
        } => {
            let preview =
                review_proposal_items(records, assertion_id, expected_preview_digest, review)?;
            preview_digest = Some(preview.preview_digest.clone());
            vec![WorkflowItem::ArchitectureProposalPreview(preview)]
        }
        WorkflowOperationRequest::Reconcile {
            applicability,
            snapshot,
            producer_version,
            evaluated_at,
        } => reconcile_items(
            records,
            applicability,
            snapshot,
            producer_version,
            evaluated_at,
            request.detail,
        )?,
        WorkflowOperationRequest::ExplainViolation {
            reconciliation_revision_id,
        } => evaluator.explain(reconciliation_revision_id, request.detail)?,
        WorkflowOperationRequest::ShowLens { lens_id } => {
            lens_items(records, lens_id, request.detail)?
        }
    };
    if let WorkflowOperationRequest::Reconcile {
        applicability,
        snapshot,
        ..
    } = &request.operation
    {
        items.extend(planned_correspondence_items(
            records,
            planned_correspondences,
            applicability,
            snapshot,
        )?);
    }
    items.sort_by_key(item_sort_key);
    let missing_correspondence_count = items
        .iter()
        .filter(|item| match item {
            WorkflowItem::ReconciliationProjection(value) => {
                value.record.subcode.as_str()
                    == elements_core::reconciliation_v6::subcode::ENDPOINT_MISSING
            }
            WorkflowItem::ConciseReconciliationProjection(value) => {
                value.subcode.as_str()
                    == elements_core::reconciliation_v6::subcode::ENDPOINT_MISSING
            }
            _ => false,
        })
        .count();
    if missing_correspondence_count > 0 {
        omissions.push(WorkflowOmission {
            reason: "reviewed_correspondence_missing",
            record_type: "correspondence_revision",
            count: missing_correspondence_count,
            follow_up: Some(
                "elements-rust correspondence candidates <ASSERTION_ID> --repo .".into(),
            ),
        });
    }
    if request.detail == WorkflowDetail::Concise {
        let hidden = expert_item_count(&items, operation);
        if hidden > 0 {
            omissions.push(WorkflowOmission {
                reason: "concise_projection",
                record_type: "expert_evidence",
                count: hidden,
                follow_up: Some(format!("show_lens_or_explain:{source_content_witness}")),
            });
        }
    }
    let expected_snapshot = match &request.operation {
        WorkflowOperationRequest::Reconcile { snapshot, .. } => Some(snapshot),
        _ => None,
    };
    let freshness = freshness_report(records, expected_snapshot);
    let intent_scaffold_coverage = match &request.operation {
        WorkflowOperationRequest::Reconcile {
            applicability,
            snapshot,
            ..
        } => Some(intent_scaffold_coverage_report(
            records,
            applicability,
            snapshot,
        )),
        _ => None,
    };
    let (items, page, page_omissions) = page_items(
        items,
        &request.page,
        operation,
        &source_content_witness,
        &request_witness(request)?,
    )?;
    omissions.extend(page_omissions);
    let retrieval_trace = if request.detail == WorkflowDetail::Expert {
        retrieval_trace(&items)
    } else {
        Vec::new()
    };
    let mut response = WorkflowResponse {
        schema_version: WORKFLOW_SCHEMA_VERSION,
        operation,
        role_projection: role_projection(request.role),
        authority: authority(),
        freshness,
        reconciliation_context: match &request.operation {
            WorkflowOperationRequest::Reconcile {
                applicability,
                snapshot,
                producer_version,
                evaluated_at,
            } => Some(ReconciliationContext {
                applicability: applicability.clone(),
                snapshot: snapshot.clone(),
                producer_version: producer_version.clone(),
                evaluated_at: evaluated_at.clone(),
            }),
            _ => None,
        },
        intent_scaffold_coverage,
        source_content_witness,
        items,
        omissions,
        retrieval_trace,
        page,
        preview_digest,
    };
    enforce_response_budget(
        &mut response,
        &request.page,
        operation,
        &request_witness(request)?,
        request.detail,
        0,
    )?;
    Ok(response)
}

/// Re-settles paging and accounting when a transport adds a known number of
/// serialized bytes to the workflow response envelope.
///
/// The additional bytes participate in both byte and approximate-token
/// budgets, and items are removed deterministically until the final transport
/// envelope fits. Continuations remain bound to the original request.
///
/// # Errors
///
/// Returns a typed input error when even an item-free response plus the
/// transport envelope cannot fit the requested bounds.
pub fn enforce_response_envelope_overhead(
    response: &mut WorkflowResponse,
    request: &WorkflowRequest,
    additional_bytes: usize,
) -> Result<(), MachineError> {
    validate_request(request)?;
    if response.operation != request.operation.operation() {
        return Err(invalid(
            "workflow response operation does not match its envelope request",
        ));
    }
    enforce_response_budget(
        response,
        &request.page,
        response.operation,
        &request_witness(request)?,
        request.detail,
        additional_bytes,
    )
}

fn validate_request(request: &WorkflowRequest) -> Result<(), MachineError> {
    if request.schema_version != WORKFLOW_SCHEMA_VERSION {
        return Err(invalid("unsupported v6 workflow request version")
            .with_detail("expected", WORKFLOW_SCHEMA_VERSION)
            .with_detail("actual", &request.schema_version));
    }
    if request.page.limit == 0 || request.page.limit > MAX_WORKFLOW_PAGE_SIZE {
        return Err(
            invalid("workflow page limit is outside the supported bound")
                .with_detail("maximum", MAX_WORKFLOW_PAGE_SIZE.to_string()),
        );
    }
    if request.page.max_bytes == 0 || request.page.max_bytes > MAX_WORKFLOW_PAGE_BYTES {
        return Err(
            invalid("workflow byte budget is outside the supported bound")
                .with_detail("maximum", MAX_WORKFLOW_PAGE_BYTES.to_string()),
        );
    }
    if request.page.max_tokens == 0 || request.page.max_tokens > MAX_WORKFLOW_PAGE_TOKENS {
        return Err(
            invalid("workflow token budget is outside the supported bound")
                .with_detail("maximum", MAX_WORKFLOW_PAGE_TOKENS.to_string()),
        );
    }
    match &request.operation {
        WorkflowOperationRequest::ReviewArchitectureProposal { assertion_id, .. }
        | WorkflowOperationRequest::ExplainViolation {
            reconciliation_revision_id: assertion_id,
        }
        | WorkflowOperationRequest::ShowLens {
            lens_id: assertion_id,
        } if assertion_id.trim().is_empty() => Err(invalid("workflow identity must not be blank")),
        _ => Ok(()),
    }
}

fn validate_records(records: &[V6Record]) -> Result<(), MachineError> {
    let validation = validate_v6_records(records);
    if let Some(issue) = validation.issues.iter().find(|issue| {
        !matches!(
            issue.code,
            V6ValidationCode::UnknownCoreRelationshipType
                | V6ValidationCode::UnresolvedRelationshipType
        )
    }) {
        return Err(invalid(format!(
            "{} {}: {}",
            issue.record_id, issue.field, issue.message
        ))
        .with_detail(
            "validation_code",
            format!("{:?}", issue.code).to_lowercase(),
        ));
    }
    Ok(())
}

pub(crate) fn source_witness(
    records: &[V6Record],
    change_records: &[ElementChangeLedgerRecord],
) -> Result<String, MachineError> {
    let mut bytes = records
        .iter()
        .map(|record| {
            serde_json::to_vec(record)
                .map_err(|error| internal(format!("serialize v6 source record: {error}")))
        })
        .collect::<Result<Vec<_>, _>>()?;
    bytes.sort();
    let mut digest = Sha256::new();
    digest.update(b"elements.workflow.source-set/v1\0");
    for record in bytes {
        digest.update(record.len().to_be_bytes());
        digest.update(record);
    }
    let mut changes = change_records
        .iter()
        .map(|record| {
            serde_json::to_vec(record)
                .map_err(|error| internal(format!("serialize Element change record: {error}")))
        })
        .collect::<Result<Vec<_>, _>>()?;
    changes.sort();
    for change in changes {
        digest.update(change.len().to_be_bytes());
        digest.update(change);
    }
    Ok(format!("sha256:{:x}", digest.finalize()))
}

fn request_witness(request: &WorkflowRequest) -> Result<String, MachineError> {
    let mut canonical = request.clone();
    canonical.page.continuation = None;
    let bytes = serde_json::to_vec(&canonical)
        .map_err(|error| internal(format!("serialize workflow request: {error}")))?;
    let mut digest = Sha256::new();
    digest.update(b"elements.workflow.request/v1\0");
    digest.update(bytes);
    Ok(format!("sha256:{:x}", digest.finalize()))
}

fn architecture_projection_items(
    records: &[V6Record],
    focus_element_ids: &[String],
    applicability: Option<&ApplicabilityContext>,
) -> Vec<WorkflowItem> {
    let assertions = current_assertions(records);
    let current_revision_ids = assertions
        .iter()
        .map(|assertion| assertion.id.as_str())
        .collect::<BTreeSet<_>>();
    let correspondences = current_correspondences(records, &current_revision_ids);
    let observed = current_observed_elements(records);
    let observed_by_id = observed
        .iter()
        .map(|record| (record.id.to_string(), *record))
        .collect::<BTreeMap<_, _>>();
    let selected_observed_ids = correspondences
        .values()
        .filter_map(|correspondence| correspondence.selected_primary_element_id.as_ref())
        .map(ToString::to_string)
        .collect::<BTreeSet<_>>();
    let placement_parents = projection_parent_ids(&assertions);
    let context = ArchitectureProjectionContext {
        records,
        applicability: applicability.cloned(),
        // Build the complete rooted projection first. Focus is applied after
        // construction so parent rows remain available as required context.
        focus: BTreeSet::new(),
        correspondences,
        observed_by_id,
        placement_parents,
    };
    let mut rows = Vec::new();
    for assertion in assertions {
        rows.extend(assertion_projection_rows(&context, assertion));
    }
    for value in observed {
        if !selected_observed_ids.contains(value.id.as_str())
            && let Some(row) = unplanned_projection_row(&context, value)
        {
            rows.push(row);
        }
    }
    focus_projection_rows(rows, focus_element_ids)
}

fn focus_projection_rows(
    mut rows: Vec<WorkflowItem>,
    focus_element_ids: &[String],
) -> Vec<WorkflowItem> {
    if focus_element_ids.is_empty() {
        return rows;
    }
    let focus = focus_element_ids.iter().cloned().collect::<BTreeSet<_>>();
    let mut retained_ids = focus.clone();
    let mut changed = true;
    while changed {
        changed = false;
        for item in &rows {
            let WorkflowItem::ArchitectureProjection(row) = item else {
                continue;
            };
            let row_identity_matches = focus.contains(row.id.as_str())
                || row.assertion.as_ref().is_some_and(|assertion| {
                    focus.contains(assertion.assertion_id.as_str())
                        || focus.contains(assertion.revision_id.as_str())
                })
                || row.observed.as_ref().is_some_and(|observed| {
                    focus.contains(observed.element_id.as_str())
                        || focus.contains(observed.revision_id.as_str())
                });
            if row_identity_matches && let Some(parent) = row.parent_id.as_deref() {
                changed |= retained_ids.insert(parent.to_owned());
            }
            if row
                .parent_id
                .as_deref()
                .is_some_and(|parent| retained_ids.contains(parent))
                && row
                    .assertion
                    .as_ref()
                    .is_some_and(|assertion| retained_ids.insert(assertion.assertion_id.clone()))
            {
                changed = true;
            }
        }
    }
    rows.retain(|item| {
        let WorkflowItem::ArchitectureProjection(row) = item else {
            return false;
        };
        architecture_row_is_focused(row, &retained_ids)
    });
    rows
}

fn projection_parent_ids(assertions: &[&PlannedArchitectureAssertion]) -> BTreeMap<String, String> {
    let mut parents = assertions
        .iter()
        .filter_map(|assertion| {
            let PlannedAssertionTarget::Placement {
                ancestor,
                descendant,
                match_semantics,
                ..
            } = &assertion.target
            else {
                return None;
            };
            (matches!(match_semantics, PlacementMatch::Direct)).then_some((
                endpoint_planned_id(descendant)?.to_owned(),
                endpoint_planned_id(ancestor)?.to_owned(),
            ))
        })
        .collect::<BTreeMap<_, _>>();
    for assertion in assertions {
        let PlannedAssertionTarget::Relationship {
            source,
            target,
            relationship_type_id,
            strength: AssertionStrength::Required,
            match_semantics: RelationshipMatch::Direct,
            ..
        } = &assertion.target
        else {
            continue;
        };
        if !matches!(
            assertion.lifecycle,
            AssertionLifecycle::Proposed | AssertionLifecycle::Accepted
        ) || relationship_type_id
            .as_ref()
            .is_none_or(|value| value.as_str() != "elements.core/semantic_member_of")
        {
            continue;
        }
        let (Some(child), Some(parent)) =
            (endpoint_planned_id(source), endpoint_planned_id(target))
        else {
            continue;
        };
        // Presentation parentage includes proposed structure; lifecycle and
        // normative markers communicate whether that structure is accepted.
        // An explicit placement assertion remains the more specific hierarchy
        // declaration when both forms describe the same child.
        parents
            .entry(child.to_owned())
            .or_insert_with(|| parent.to_owned());
    }
    parents
}

struct ArchitectureProjectionContext<'a> {
    records: &'a [V6Record],
    applicability: Option<ApplicabilityContext>,
    focus: BTreeSet<String>,
    correspondences: BTreeMap<&'a str, &'a CorrespondenceRevision>,
    observed_by_id: BTreeMap<String, &'a ObservedElementRecord>,
    placement_parents: BTreeMap<String, String>,
}

fn assertion_projection_rows(
    context: &ArchitectureProjectionContext<'_>,
    assertion: &PlannedArchitectureAssertion,
) -> Vec<WorkflowItem> {
    let correspondence = context.correspondences.get(assertion.id.as_str()).copied();
    let observed_reference = correspondence
        .and_then(|value| value.selected_primary_element_id.as_ref())
        .and_then(|id| context.observed_by_id.get(id.as_str()))
        .map(|value| architecture_observed_reference(value));
    let applicability_match =
        projection_applicability(&assertion.applicability, context.applicability.as_ref());
    let direct = architecture_conformance(
        context.records,
        assertion,
        ReconciliationAspect::Local,
        context.applicability.as_ref(),
    );
    let aggregate = architecture_conformance(
        context.records,
        assertion,
        ReconciliationAspect::Aggregate,
        context.applicability.as_ref(),
    );
    let mut witnesses = vec![assertion.content_witness.to_string()];
    witnesses.extend(correspondence.map(|value| value.content_witness.to_string()));
    witnesses.extend(
        observed_reference
            .as_ref()
            .map(|value| value.content_witness.clone()),
    );
    witnesses.extend(
        [&direct, &aggregate]
            .into_iter()
            .filter_map(|value| value.content_witness.clone()),
    );
    witnesses.sort();
    witnesses.dedup();
    let row = ArchitectureProjectionRow {
        id: format!("architecture:assertion:{}", assertion.id),
        presentation_kind: if matches!(&assertion.target, PlannedAssertionTarget::Node { .. }) {
            ArchitecturePresentationKind::PlannedConstituent
        } else {
            ArchitecturePresentationKind::PlannedConstraint
        },
        presentation_only: false,
        display_name: assertion_display_name(assertion),
        parent_id: assertion_presentation_parent(assertion, &context.placement_parents),
        descendant_id: None,
        assertion: Some(assertion_reference(assertion)),
        observed: observed_reference,
        lifecycle: Some(assertion.lifecycle),
        target_kind: Some(assertion_target_kind(&assertion.target)),
        normative: assertion.lifecycle == AssertionLifecycle::Accepted
            && assertion_is_attributable(assertion)
            && applicability_match == ApplicabilityMatch::Applicable,
        applicability: applicability_label(applicability_match),
        relationship_constraint: assertion_relationship_constraint(&assertion.target),
        direct_conformance: direct,
        aggregate_conformance: aggregate,
        source_witnesses: witnesses,
    };
    let mut rows = architecture_row_is_focused(&row, &context.focus)
        .then_some(WorkflowItem::ArchitectureProjection(row))
        .into_iter()
        .collect::<Vec<_>>();
    if let Some(ellipsis) = level_skip_ellipsis(assertion, applicability_match)
        && architecture_row_is_focused(&ellipsis, &context.focus)
    {
        rows.push(WorkflowItem::ArchitectureProjection(ellipsis));
    }
    rows
}

fn assertion_presentation_parent(
    assertion: &PlannedArchitectureAssertion,
    placement_parents: &BTreeMap<String, String>,
) -> Option<String> {
    // Constraint rows live with the constituent whose local architecture they
    // constrain; canonical assertion identity remains independent of this view.
    match &assertion.target {
        PlannedAssertionTarget::Node { .. } => placement_parents
            .get(assertion.assertion_id.as_str())
            .cloned(),
        PlannedAssertionTarget::Relationship { source, .. } => {
            endpoint_planned_id(source).map(ToOwned::to_owned)
        }
        PlannedAssertionTarget::Placement { descendant, .. } => {
            endpoint_planned_id(descendant).map(ToOwned::to_owned)
        }
        PlannedAssertionTarget::Cardinality { subject, .. } => {
            endpoint_planned_id(subject).map(ToOwned::to_owned)
        }
    }
}

fn level_skip_ellipsis(
    assertion: &PlannedArchitectureAssertion,
    applicability: ApplicabilityMatch,
) -> Option<ArchitectureProjectionRow> {
    let PlannedAssertionTarget::Placement {
        ancestor,
        descendant,
        match_semantics: PlacementMatch::DescendantPath,
        ..
    } = &assertion.target
    else {
        return None;
    };
    Some(ArchitectureProjectionRow {
        id: format!("architecture:ellipsis:{}", assertion.id),
        presentation_kind: ArchitecturePresentationKind::LevelSkipEllipsis,
        presentation_only: true,
        display_name: "…".into(),
        parent_id: Some(endpoint_planned_id(ancestor)?.to_owned()),
        descendant_id: Some(endpoint_planned_id(descendant)?.to_owned()),
        assertion: Some(assertion_reference(assertion)),
        observed: None,
        lifecycle: Some(assertion.lifecycle),
        target_kind: Some("placement"),
        normative: false,
        applicability: applicability_label(applicability),
        relationship_constraint: ArchitectureRelationshipConstraint::NotApplicable,
        direct_conformance: unevaluated_conformance(ReconciliationAspect::Local),
        aggregate_conformance: unevaluated_conformance(ReconciliationAspect::Aggregate),
        source_witnesses: vec![assertion.content_witness.to_string()],
    })
}

fn unplanned_projection_row(
    context: &ArchitectureProjectionContext<'_>,
    value: &ObservedElementRecord,
) -> Option<WorkflowItem> {
    let applicability_match =
        projection_applicability(&value.applicability, context.applicability.as_ref());
    let row = ArchitectureProjectionRow {
        id: format!("architecture:unplanned:{}", value.revision_id),
        presentation_kind: ArchitecturePresentationKind::UnplannedConstituent,
        presentation_only: false,
        display_name: value.name.clone().unwrap_or_else(|| value.id.to_string()),
        parent_id: None,
        descendant_id: None,
        assertion: None,
        observed: Some(architecture_observed_reference(value)),
        lifecycle: None,
        target_kind: None,
        normative: false,
        applicability: applicability_label(applicability_match),
        relationship_constraint: ArchitectureRelationshipConstraint::Unconstrained,
        direct_conformance: unevaluated_conformance(ReconciliationAspect::Local),
        aggregate_conformance: unevaluated_conformance(ReconciliationAspect::Aggregate),
        source_witnesses: vec![
            value.content_witness.to_string(),
            value.snapshot.content_witness.to_string(),
        ],
    };
    architecture_row_is_focused(&row, &context.focus)
        .then_some(WorkflowItem::ArchitectureProjection(row))
}

fn current_correspondences<'a>(
    records: &'a [V6Record],
    current_assertion_revision_ids: &BTreeSet<&str>,
) -> BTreeMap<&'a str, &'a CorrespondenceRevision> {
    let current_correspondence_revision_ids = current_correspondence_revision_ids(records);
    let mut current = BTreeMap::<&str, &CorrespondenceRevision>::new();
    for value in records.iter().filter_map(|record| match record {
        V6Record::Correspondence(value)
            if current_correspondence_revision_ids.contains(value.revision_id.as_str())
                && current_assertion_revision_ids
                    .contains(value.planned_assertion_revision_id.as_str()) =>
        {
            Some(value)
        }
        _ => None,
    }) {
        current
            .entry(value.planned_assertion_revision_id.as_str())
            .and_modify(|retained| {
                if (
                    value.revision,
                    value.recorded_at.as_str(),
                    value.revision_id.as_str(),
                    value.content_witness.as_str(),
                ) > (
                    retained.revision,
                    retained.recorded_at.as_str(),
                    retained.revision_id.as_str(),
                    retained.content_witness.as_str(),
                ) {
                    *retained = value;
                }
            })
            .or_insert(value);
    }
    current
}

fn architecture_conformance(
    records: &[V6Record],
    assertion: &PlannedArchitectureAssertion,
    aspect: ReconciliationAspect,
    applicability: Option<&ApplicabilityContext>,
) -> ArchitectureConformanceProjection {
    if assertion.lifecycle != AssertionLifecycle::Accepted {
        return ArchitectureConformanceProjection {
            aspect,
            state: None,
            evidence_state: if assertion.lifecycle == AssertionLifecycle::NotApplicable {
                ArchitectureEvidenceState::NotApplicable
            } else {
                ArchitectureEvidenceState::NotEvaluated
            },
            reconciliation_revision_id: None,
            content_witness: None,
        };
    }
    let reconciliation = records
        .iter()
        .filter_map(|record| match record {
            V6Record::Reconciliation(value)
                if value.planned_assertion_revision_id == assertion.id
                    && value.aspect == aspect =>
            {
                let applicability_rank =
                    applicability.map_or(2, |context| {
                        match applicability_match(&value.applicability, context) {
                            ApplicabilityMatch::Applicable => 2,
                            ApplicabilityMatch::Indeterminate => 1,
                            ApplicabilityMatch::Incompatible => 0,
                        }
                    });
                (applicability_rank > 0).then_some((applicability_rank, value))
            }
            _ => None,
        })
        .max_by(|(left_rank, left), (right_rank, right)| {
            (
                left_rank,
                left.evaluated_at.as_str(),
                left.revision,
                left.revision_id.as_str(),
                left.content_witness.as_str(),
            )
                .cmp(&(
                    right_rank,
                    right.evaluated_at.as_str(),
                    right.revision,
                    right.revision_id.as_str(),
                    right.content_witness.as_str(),
                ))
        })
        .map(|(_, value)| value);
    let Some(reconciliation) = reconciliation else {
        return ArchitectureConformanceProjection {
            aspect,
            state: None,
            evidence_state: ArchitectureEvidenceState::Indeterminate,
            reconciliation_revision_id: None,
            content_witness: None,
        };
    };
    ArchitectureConformanceProjection {
        aspect,
        state: Some(reconciliation.state),
        evidence_state: reconciliation_evidence_state(assertion, reconciliation.state),
        reconciliation_revision_id: Some(reconciliation.revision_id.to_string()),
        content_witness: Some(reconciliation.content_witness.to_string()),
    }
}

fn reconciliation_evidence_state(
    assertion: &PlannedArchitectureAssertion,
    state: ReconciliationState,
) -> ArchitectureEvidenceState {
    match state {
        ReconciliationState::Satisfied
            if matches!(
                &assertion.target,
                PlannedAssertionTarget::Relationship {
                    strength: AssertionStrength::Prohibited,
                    ..
                }
            ) =>
        {
            ArchitectureEvidenceState::ConfirmedAbsence
        }
        ReconciliationState::Satisfied | ReconciliationState::Violated => {
            ArchitectureEvidenceState::ConfirmedPresent
        }
        ReconciliationState::Missing => ArchitectureEvidenceState::Missing,
        ReconciliationState::Ambiguous => ArchitectureEvidenceState::Ambiguous,
        ReconciliationState::Indeterminate => ArchitectureEvidenceState::Indeterminate,
        ReconciliationState::Stale => ArchitectureEvidenceState::Stale,
        ReconciliationState::NotApplicable => ArchitectureEvidenceState::NotApplicable,
        ReconciliationState::Superseded => ArchitectureEvidenceState::Superseded,
    }
}

const fn unevaluated_conformance(
    aspect: ReconciliationAspect,
) -> ArchitectureConformanceProjection {
    ArchitectureConformanceProjection {
        aspect,
        state: None,
        evidence_state: ArchitectureEvidenceState::NotEvaluated,
        reconciliation_revision_id: None,
        content_witness: None,
    }
}

fn architecture_observed_reference(value: &ObservedElementRecord) -> ArchitectureObservedReference {
    ArchitectureObservedReference {
        element_id: value.id.to_string(),
        revision_id: value.revision_id.to_string(),
        content_witness: value.content_witness.to_string(),
    }
}

fn projection_applicability(
    retained: &ApplicabilityContext,
    requested: Option<&ApplicabilityContext>,
) -> ApplicabilityMatch {
    requested.map_or(ApplicabilityMatch::Applicable, |value| {
        applicability_match(retained, value)
    })
}

const fn applicability_label(value: ApplicabilityMatch) -> &'static str {
    match value {
        ApplicabilityMatch::Applicable => "applicable",
        ApplicabilityMatch::Indeterminate => "indeterminate",
        ApplicabilityMatch::Incompatible => "incompatible",
    }
}

const fn assertion_target_kind(target: &PlannedAssertionTarget) -> &'static str {
    match target {
        PlannedAssertionTarget::Node { .. } => "node",
        PlannedAssertionTarget::Relationship { .. } => "relationship",
        PlannedAssertionTarget::Placement { .. } => "placement",
        PlannedAssertionTarget::Cardinality { .. } => "cardinality",
    }
}

const fn assertion_relationship_constraint(
    target: &PlannedAssertionTarget,
) -> ArchitectureRelationshipConstraint {
    match target {
        PlannedAssertionTarget::Relationship {
            strength: AssertionStrength::Required,
            ..
        } => ArchitectureRelationshipConstraint::Required,
        PlannedAssertionTarget::Relationship {
            strength: AssertionStrength::Prohibited,
            ..
        } => ArchitectureRelationshipConstraint::Prohibited,
        PlannedAssertionTarget::Node { .. } => ArchitectureRelationshipConstraint::Unconstrained,
        PlannedAssertionTarget::Placement { .. } | PlannedAssertionTarget::Cardinality { .. } => {
            ArchitectureRelationshipConstraint::NotApplicable
        }
    }
}

fn assertion_display_name(assertion: &PlannedArchitectureAssertion) -> String {
    match &assertion.target {
        PlannedAssertionTarget::Node { name, .. } => name.to_string(),
        PlannedAssertionTarget::Relationship { .. }
        | PlannedAssertionTarget::Placement { .. }
        | PlannedAssertionTarget::Cardinality { .. } => assertion.rationale.clone(),
    }
}

fn endpoint_planned_id(endpoint: &AssertionEndpoint) -> Option<&str> {
    match endpoint {
        AssertionEndpoint::PlannedElement(value) => Some(value.planned_element_id.as_str()),
        AssertionEndpoint::Selector(_) => None,
    }
}

fn architecture_row_is_focused(row: &ArchitectureProjectionRow, focus: &BTreeSet<String>) -> bool {
    focus.is_empty()
        || focus.contains(row.id.as_str())
        || row.assertion.as_ref().is_some_and(|value| {
            focus.contains(value.assertion_id.as_str())
                || focus.contains(value.revision_id.as_str())
        })
        || row.observed.as_ref().is_some_and(|value| {
            focus.contains(value.element_id.as_str()) || focus.contains(value.revision_id.as_str())
        })
        || row
            .parent_id
            .as_ref()
            .is_some_and(|value| focus.contains(value.as_str()))
        || row
            .descendant_id
            .as_ref()
            .is_some_and(|value| focus.contains(value.as_str()))
}

fn proposal_preview(
    proposal: &PlannedArchitectureAssertion,
) -> Result<ArchitectureProposalPreview, MachineError> {
    if proposal.lifecycle != AssertionLifecycle::Proposed || proposal.lifecycle_decision.is_some() {
        return Err(invalid(
            "propose_architecture accepts only non-normative proposed assertion revisions",
        ));
    }
    let validation = validate_v6_records(&[V6Record::PlannedAssertion(proposal.clone())]);
    if validation.has_errors() {
        return Err(invalid("architecture proposal is not a valid v6 assertion")
            .with_detail("issue_count", validation.issues.len().to_string()));
    }
    let bytes = serde_json::to_vec(proposal)
        .map_err(|error| internal(format!("serialize architecture proposal: {error}")))?;
    Ok(ArchitectureProposalPreview {
        proposal: proposal.clone(),
        preview_digest: format!("sha256:{:x}", Sha256::digest(bytes)),
        authoritative: false,
        would_be_normative_if_applied: false,
        mutates_authoritative_records: false,
        validation_issues: validation.issues,
    })
}

fn review_proposal_items(
    records: &[V6Record],
    assertion_id: &str,
    expected_preview_digest: &str,
    review: &ReviewPreviewRequest,
) -> Result<ArchitectureProposalPreview, MachineError> {
    let retained = RetainedAssertions::try_from_records(records.iter().filter_map(|record| {
        if let V6Record::PlannedAssertion(value) = record {
            Some(value.clone())
        } else {
            None
        }
    }))
    .map_err(MachineError::from)?;
    let current = retained.current(assertion_id).ok_or_else(|| {
        MachineError::new(
            ErrorKind::NotFound,
            format!("unknown planned assertion {assertion_id:?}"),
            false,
        )
    })?;
    if !matches!(
        current.lifecycle,
        AssertionLifecycle::Proposed | AssertionLifecycle::Deferred
    ) {
        return Err(MachineError::new(
            ErrorKind::Conflict,
            "only proposed or deferred architecture can enter proposal review",
            false,
        ));
    }
    let current_digest = format!(
        "sha256:{:x}",
        Sha256::digest(
            serde_json::to_vec(current)
                .map_err(|error| internal(format!("serialize reviewed proposal: {error}")))?
        )
    );
    if current_digest != expected_preview_digest {
        return Err(MachineError::new(
            ErrorKind::StaleState,
            "review preview digest does not match the current proposed assertion bytes",
            true,
        )
        .with_detail("expected_preview_digest", expected_preview_digest)
        .with_detail("actual_preview_digest", current_digest));
    }
    if review.authority_witness.as_str() != expected_preview_digest {
        return Err(invalid(
            "review authority witness must bind the exact reviewed proposal digest",
        )
        .with_detail("expected_authority_witness", expected_preview_digest)
        .with_detail(
            "actual_authority_witness",
            review.authority_witness.to_string(),
        ));
    }
    let decision = ReviewAttribution {
        actor: review.actor.clone(),
        authority_witness: review.authority_witness.clone(),
        rationale: review.rationale.clone(),
    };
    let transition = match review.decision {
        ReviewDecision::Accept => AssertionTransition::Accept(decision),
        ReviewDecision::Reject => AssertionTransition::Reject(decision),
        ReviewDecision::Defer => AssertionTransition::Defer {
            rationale: review.rationale.to_string(),
        },
    };
    let candidate = retained
        .preview_transition(
            assertion_id,
            RevisionAttribution {
                revision_id: review.revision_id.clone(),
                recorded_at: review.recorded_at.clone(),
                provenance: review.provenance.clone(),
            },
            transition,
        )
        .map_err(MachineError::from)?;
    let bytes = serde_json::to_vec(&candidate)
        .map_err(|error| internal(format!("serialize architecture review preview: {error}")))?;
    Ok(ArchitectureProposalPreview {
        authoritative: false,
        would_be_normative_if_applied: candidate.lifecycle == AssertionLifecycle::Accepted,
        proposal: candidate,
        preview_digest: format!("sha256:{:x}", Sha256::digest(bytes)),
        mutates_authoritative_records: false,
        validation_issues: Vec::new(),
    })
}

fn reconcile_items(
    records: &[V6Record],
    applicability: &ApplicabilityContext,
    snapshot: &SnapshotWitness,
    producer_version: &V6Identity,
    evaluated_at: &V6Identity,
    detail: WorkflowDetail,
) -> Result<Vec<WorkflowItem>, MachineError> {
    ReconciliationService::evaluate(
        records,
        &ReconciliationRun {
            applicability: applicability.clone(),
            snapshot: snapshot.clone(),
            producer_version: producer_version.clone(),
            evaluated_at: evaluated_at.clone(),
        },
    )
    .map_err(MachineError::from)
    .map(|outcomes| {
        outcomes
            .into_iter()
            .map(|outcome| match detail {
                WorkflowDetail::Concise => WorkflowItem::ConciseReconciliationProjection(
                    ConciseReconciliationProjection::from_outcome(&outcome),
                ),
                WorkflowDetail::Expert => {
                    WorkflowItem::ReconciliationProjection(ReconciliationProjection {
                        record: outcome.record,
                        hard_gate: outcome.hard_gate,
                        freshness_witnesses: outcome
                            .freshness_witnesses
                            .into_iter()
                            .map(|value| value.to_string())
                            .collect(),
                        analyzer_witnesses: outcome
                            .analyzer_witnesses
                            .into_iter()
                            .map(|value| value.to_string())
                            .collect(),
                    })
                }
            })
            .collect()
    })
}

/// Build the always-on advisory from the same exact snapshot and applicability
/// context as the normative reconciler.  This is a projection only: it never
/// changes the reconciliation rows, freshness classification, or hard gate.
#[allow(clippy::too_many_lines)]
fn intent_scaffold_coverage_report(
    records: &[V6Record],
    applicability: &ApplicabilityContext,
    snapshot: &SnapshotWitness,
) -> elements_schema::IntentScaffoldCoverageReport {
    let assertions = current_assertions(records);
    let current_revision_ids = assertions
        .iter()
        .map(|assertion| assertion.id.as_str())
        .collect::<BTreeSet<_>>();
    let correspondences = current_correspondences(records, &current_revision_ids);
    let observed = current_observed_elements(records);
    let mut observed_by_id = BTreeMap::<&str, &ObservedElementRecord>::new();
    for value in &observed {
        observed_by_id.insert(value.id.as_str(), value);
    }

    let mut broad_candidates = observed
        .iter()
        .filter_map(|value| {
            let kind = value.element_kind.as_str();
            if kind != "package" && kind != "directory" {
                return None;
            }
            let path = value.semantic_locator.as_ref().and_then(|locator| {
                (!locator.repo_relative_path.is_empty())
                    .then_some(locator.repo_relative_path.as_str())
                    .or_else(|| {
                        (!locator.package_path.is_empty()).then_some(locator.package_path.as_str())
                    })
            })?;
            Some((*value, path, kind))
        })
        .collect::<Vec<_>>();
    broad_candidates
        .sort_by(|left, right| left.1.cmp(right.1).then_with(|| left.0.id.cmp(&right.0.id)));
    let package_available = broad_candidates.iter().any(|(_, path, kind)| {
        *kind == "package" && crate::scaffold::scaffold_unit_exclusion(path).is_none()
    });
    let use_package_units = package_available;
    let mut units = Vec::new();
    let mut excluded_units = Vec::new();
    for (value, path, kind) in &broad_candidates {
        if let Some(rationale) = crate::scaffold::scaffold_unit_exclusion(path) {
            excluded_units.push(ScaffoldCoverageExclusion {
                unit_id: value.id.clone(),
                rationale,
            });
            continue;
        }
        let selected = if use_package_units {
            *kind == "package"
        } else {
            *kind == "directory" && path.split('/').count() == 1
        };
        if selected {
            units.push(ScaffoldCoverageUnit {
                unit_id: value.id.clone(),
                kind: value.element_kind.clone(),
                path: V6Identity::new(*path).expect("observed path is a valid identity"),
                observed_revision_ids: vec![value.revision_id.clone()],
                observed_content_witnesses: vec![value.content_witness.clone()],
            });
        }
    }
    units.sort_by(|left, right| {
        left.path
            .cmp(&right.path)
            .then(left.unit_id.cmp(&right.unit_id))
    });
    let unit_ids = units
        .iter()
        .map(|unit| unit.unit_id.as_str())
        .collect::<BTreeSet<_>>();
    let unit_by_path = units
        .iter()
        .map(|unit| (unit.path.as_str(), unit.unit_id.clone()))
        .collect::<BTreeMap<_, _>>();
    let observed_to_unit = observed
        .iter()
        .filter_map(|value| {
            if unit_ids.contains(value.id.as_str()) {
                return Some((value.id.as_str(), value.id.clone()));
            }
            let locator = value.semantic_locator.as_ref()?;
            let package_path =
                (!locator.package_path.is_empty()).then_some(locator.package_path.as_str());
            let source_path = (!locator.repo_relative_path.is_empty())
                .then_some(locator.repo_relative_path.as_str());
            let candidate = package_path
                .and_then(|path| unit_by_path.get(path))
                .or_else(|| {
                    source_path.and_then(|path| {
                        let top = path.split('/').next()?;
                        unit_by_path.get(top)
                    })
                })?;
            Some((value.id.as_str(), candidate.clone()))
        })
        .collect::<BTreeMap<_, _>>();

    let accepted_intents = assertions
        .iter()
        .filter(|assertion| assertion.lifecycle == AssertionLifecycle::Accepted)
        .map(|assertion| {
            let (expectation, rationale) = match &assertion.target {
                PlannedAssertionTarget::Node {
                    direct_realization, ..
                } => match direct_realization {
                    elements_schema::DirectRealization::Required
                    | elements_schema::DirectRealization::Permitted => (
                        IntentScaffoldExpectation::Direct,
                        V6Identity::new("rationale:accepted-node-realization")
                            .expect("static rationale is valid"),
                    ),
                    elements_schema::DirectRealization::Unasserted => (
                        IntentScaffoldExpectation::Abstract,
                        V6Identity::new("rationale:unasserted-node")
                            .expect("static rationale is valid"),
                    ),
                },
                PlannedAssertionTarget::Relationship { .. }
                | PlannedAssertionTarget::Placement { .. }
                | PlannedAssertionTarget::Cardinality { .. } => (
                    IntentScaffoldExpectation::Excluded,
                    V6Identity::new("rationale:structural-constraint")
                        .expect("static rationale is valid"),
                ),
            };
            let applicability = match applicability_match(&assertion.applicability, applicability) {
                ApplicabilityMatch::Applicable => IntentScaffoldApplicability::Applicable,
                ApplicabilityMatch::Incompatible => IntentScaffoldApplicability::NotApplicable,
                ApplicabilityMatch::Indeterminate => IntentScaffoldApplicability::Indeterminate,
            };
            AcceptedIntentCoverage {
                intent_id: assertion.assertion_id.clone(),
                intent_revision_id: assertion.id.clone(),
                intent_content_witness: assertion.content_witness.clone(),
                expectation,
                applicability,
                rationale,
            }
        })
        .collect::<Vec<_>>();

    let mut correspondence_evidence = Vec::new();
    for (&intent_revision_id, &correspondence) in &correspondences {
        let mut evidence = IntentScaffoldCorrespondenceEvidence {
            correspondence_revision_id: correspondence.revision_id.clone(),
            intent_revision_id: V6Identity::new(intent_revision_id)
                .expect("assertion revision is a valid identity"),
            state: if correspondence.snapshot == *snapshot {
                IntentScaffoldEvidenceState::Current
            } else {
                IntentScaffoldEvidenceState::Stale
            },
            scaffold_unit_ids: correspondence
                .selected_primary_element_id
                .as_ref()
                .and_then(|id| observed_to_unit.get(id.as_str()))
                .into_iter()
                .filter(|unit| unit_ids.contains(unit.as_str()))
                .cloned()
                .collect(),
            observed_revision_ids: correspondence
                .selected_primary_element_id
                .as_ref()
                .and_then(|id| observed_by_id.get(id.as_str()))
                .map(|value| vec![value.revision_id.clone()])
                .unwrap_or_default(),
            evidence_witnesses: vec![correspondence.content_witness.clone()],
        };
        if correspondence.ambiguous {
            evidence.state = IntentScaffoldEvidenceState::Indeterminate;
        } else if evidence.scaffold_unit_ids.is_empty()
            && evidence.state == IntentScaffoldEvidenceState::Current
        {
            evidence.state = IntentScaffoldEvidenceState::Absent;
        }
        correspondence_evidence.push(evidence);
    }
    correspondence_evidence.sort_by(|left, right| {
        left.intent_revision_id.cmp(&right.intent_revision_id).then(
            left.correspondence_revision_id
                .cmp(&right.correspondence_revision_id),
        )
    });

    let observation_state = if units.is_empty() {
        IntentScaffoldObservationState::NotObserved
    } else if units.iter().any(|unit| {
        observed_by_id
            .get(unit.unit_id.as_str())
            .is_some_and(|value| value.snapshot != *snapshot)
    }) {
        IntentScaffoldObservationState::Stale
    } else {
        IntentScaffoldObservationState::Complete
    };
    let input = IntentScaffoldCoverageInput {
        accepted_intents,
        correspondences: correspondence_evidence,
        scaffold_units: units,
        exclusions: excluded_units,
        observation_coverage: IntentScaffoldObservationCoverage {
            state: observation_state,
            coverage_revision_ids: vec![V6Identity::new(format!(
                "scaffold-broad-units:{}",
                snapshot.snapshot_id
            ))
            .expect("snapshot-scoped coverage identity is valid")],
            snapshot: Some(snapshot.clone()),
            evidence_witnesses: vec![snapshot.content_witness.clone()],
            limitations: Some(
                "ordinary reconcile derives package/crate or top-level directory units from the selected observed snapshot; unsupported, generated, fixture, vendor, symlink, and build populations remain outside this claim".into(),
            ),
        },
        max_findings: elements_schema::INTENT_SCAFFOLD_COVERAGE_MAX_FINDINGS,
    };
    let mut report = elements_core::evaluate_intent_scaffold_coverage(&input);
    report.containment_shape = Some(containment_shape_report(
        records,
        &assertions,
        &correspondences,
        &observed_by_id,
        &observed_to_unit,
        applicability,
        snapshot,
    ));
    report
}

fn planned_correspondence_items(
    records: &[V6Record],
    revisions: &[PlannedCorrespondenceRevision],
    applicability: &ApplicabilityContext,
    snapshot: &SnapshotWitness,
) -> Result<Vec<WorkflowItem>, MachineError> {
    resolve_planned_correspondences(records, revisions, applicability, snapshot).map(|values| {
        values
            .into_iter()
            .map(WorkflowItem::PlannedCorrespondenceResolution)
            .collect()
    })
}

/// Resolves every current applicable retained v7 revision without workflow
/// paging. Bundle construction and the explicit batch correspondence command
/// use this complete bounded authority set.
///
/// # Errors
///
/// Returns a typed error when a retained revision is malformed or a resolution
/// cannot be derived from the supplied observations.
///
/// # Panics
///
/// Panics only if one of the static conflict reason identities is malformed;
/// those identities are compile-time literals covered by the schema tests.
#[allow(clippy::too_many_lines)]
pub fn resolve_planned_correspondences(
    records: &[V6Record],
    revisions: &[PlannedCorrespondenceRevision],
    applicability: &ApplicabilityContext,
    snapshot: &SnapshotWitness,
) -> Result<Vec<PlannedCorrespondenceResolution>, MachineError> {
    let mut current = BTreeMap::<String, &PlannedCorrespondenceRevision>::new();
    for revision in revisions {
        revision.validate().map_err(|error| invalid(&error))?;
        if revision.record.applicability.project_id != applicability.project_id {
            continue;
        }
        current
            .entry(revision.planned_correspondence_id.to_string())
            .and_modify(|existing| {
                if revision.revision > existing.revision {
                    *existing = revision;
                }
            })
            .or_insert(revision);
    }

    current
        .into_values()
        .map(|revision| {
            let resolved =
                elements_core::planned_correspondence::resolve_planned_correspondence_at(
                    &revision.record,
                    records,
                    snapshot,
                )
                .map_err(|error| {
                    invalid(format!("resolve retained planned correspondence: {error}"))
                })?;
            if revision.record.lifecycle.is_some_and(|lifecycle| {
                lifecycle != elements_schema::PlannedCorrespondenceLifecycle::Active
            }) {
                return Ok(PlannedCorrespondenceResolution {
                    planned_correspondence_revision_id: revision.revision_id.clone(),
                    planned_correspondence_witness: revision.content_witness.clone(),
                    resolved,
                    conflicts: Vec::new(),
                });
            }
            let mut conflicts = Vec::new();

            for correspondence in records.iter().filter_map(|record| match record {
                V6Record::Correspondence(value)
                    if value.planned_assertion_id == revision.record.planned_assertion_id
                        && revision
                            .record
                            .planned_assertion_revision_id
                            .as_ref()
                            .is_none_or(|revision_id| {
                                value.planned_assertion_revision_id == *revision_id
                                    && revision.record.planned_assertion_witness.as_ref()
                                        == Some(&value.planned_assertion_witness)
                            })
                        && value.snapshot == *snapshot
                        && value.applicability.project_id == applicability.project_id =>
                {
                    Some(value)
                }
                _ => None,
            }) {
                if let Some(primary) = &correspondence.selected_primary_element_id {
                    let v7_matches = resolved
                        .candidates
                        .iter()
                        .any(|candidate| candidate.observed_element_id == *primary);
                    if !v7_matches {
                        conflicts.push(PlannedCorrespondenceConflict {
                            kind: PlannedCorrespondenceConflictKind::V6Correspondence,
                            planned_correspondence_id: revision
                                .record
                                .planned_correspondence_id
                                .clone(),
                            planned_assertion_id: revision.record.planned_assertion_id.clone(),
                            v6_correspondence_revision_id: Some(correspondence.revision_id.clone()),
                            observed_element_id: Some(primary.clone()),
                            reason: V6Identity::new("v6_selected_primary_disagrees")
                                .expect("static conflict reason is valid"),
                        });
                    }
                }
            }

            let placement_revision_ids = records
                .iter()
                .filter_map(|record| match record {
                    V6Record::PlannedAssertion(value)
                        if value.assertion_id == revision.record.planned_assertion_id
                            && revision
                                .record
                                .planned_assertion_revision_id
                                .as_ref()
                                .is_none_or(|revision_id| value.id == *revision_id)
                            && revision
                                .record
                                .planned_assertion_witness
                                .as_ref()
                                .is_none_or(|witness| value.content_witness == *witness)
                            && matches!(value.target, PlannedAssertionTarget::Placement { .. }) =>
                    {
                        Some(value.id.clone())
                    }
                    _ => None,
                })
                .collect::<BTreeSet<_>>();
            let placement_is_satisfied = records.iter().any(|record| {
                matches!(
                    record,
                    V6Record::Reconciliation(value)
                        if placement_revision_ids.contains(&value.planned_assertion_revision_id)
                            && value.snapshot == *snapshot
                            && value.applicability.project_id == applicability.project_id
                            && value.state == ReconciliationState::Satisfied
                            && value.subcode.as_str().starts_with("placement.")
                )
            });
            if placement_is_satisfied
                && resolved.state != elements_schema::ResolvedCorrespondenceState::Satisfied
            {
                conflicts.push(PlannedCorrespondenceConflict {
                    kind: PlannedCorrespondenceConflictKind::PhysicalPlacement,
                    planned_correspondence_id: revision.record.planned_correspondence_id.clone(),
                    planned_assertion_id: revision.record.planned_assertion_id.clone(),
                    v6_correspondence_revision_id: None,
                    observed_element_id: resolved
                        .candidates
                        .first()
                        .map(|value| value.observed_element_id.clone()),
                    reason: V6Identity::new("v6_physical_placement_disagrees")
                        .expect("static conflict reason is valid"),
                });
            }

            Ok(PlannedCorrespondenceResolution {
                planned_correspondence_revision_id: revision.revision_id.clone(),
                planned_correspondence_witness: revision.content_witness.clone(),
                resolved,
                conflicts,
            })
        })
        .collect()
}

/// Resolves all current retained v7 revisions and returns a bounded aggregate
/// suitable for a fresh-context agent.
///
/// # Errors
///
/// Returns a typed error when a retained revision is malformed, a resolution
/// cannot be derived, or the requested output bound is invalid.
pub fn resolve_planned_correspondence_batch(
    records: &[V6Record],
    revisions: &[PlannedCorrespondenceRevision],
    applicability: &ApplicabilityContext,
    snapshot: &SnapshotWitness,
    limit: usize,
    continuation: Option<&str>,
) -> Result<elements_schema::PlannedCorrespondenceBatchResolution, MachineError> {
    let resolutions = resolve_planned_correspondences(records, revisions, applicability, snapshot)?;
    let request_witness = planned_correspondence_batch_request_witness(
        records,
        revisions,
        applicability,
        snapshot,
        limit,
    )
    .map_err(|error| {
        internal(format!(
            "witness planned correspondence batch request: {error}"
        ))
    })?;
    let offset = decode_planned_correspondence_batch_continuation(continuation, &request_witness)?;
    let resolutions_total = resolutions.len();
    let next_offset = offset.saturating_add(limit).min(resolutions_total);
    let next_continuation = (next_offset < resolutions_total)
        .then(|| encode_planned_correspondence_batch_continuation(&request_witness, next_offset));
    let report = elements_schema::PlannedCorrespondenceBatchResolution::from_resolutions_page(
        applicability.project_id.clone(),
        snapshot.clone(),
        resolutions,
        limit,
        offset,
        next_continuation,
    )
    .map_err(|error| invalid(format!("build planned correspondence batch: {error}")))?;
    let output_bytes = serde_json::to_vec(&report)
        .map_err(|error| internal(format!("serialize planned correspondence batch: {error}")))?
        .len();
    let serialized_output_bytes = output_bytes.saturating_add(1); // primary JSON adds one newline
    if serialized_output_bytes > crate::operation_registry::MAX_OPERATION_OUTPUT_BYTES {
        return Err(
            invalid("planned correspondence batch exceeds the operation output bound")
                .with_detail("output_bytes", serialized_output_bytes.to_string())
                .with_detail(
                    "maximum_output_bytes",
                    crate::operation_registry::MAX_OPERATION_OUTPUT_BYTES.to_string(),
                ),
        );
    }
    Ok(report)
}

fn planned_correspondence_batch_request_witness(
    records: &[V6Record],
    revisions: &[PlannedCorrespondenceRevision],
    applicability: &ApplicabilityContext,
    snapshot: &SnapshotWitness,
    limit: usize,
) -> Result<String, String> {
    let bytes = serde_json::to_vec(&(records, revisions, applicability, snapshot, limit))
        .map_err(|error| error.to_string())?;
    Ok(format!("{:x}", Sha256::digest(bytes)))
}

fn encode_planned_correspondence_batch_continuation(witness: &str, offset: usize) -> String {
    format!("pcb1.{witness}.{offset}")
}

fn decode_planned_correspondence_batch_continuation(
    continuation: Option<&str>,
    witness: &str,
) -> Result<usize, MachineError> {
    let Some(continuation) = continuation else {
        return Ok(0);
    };
    let parts = continuation.split('.').collect::<Vec<_>>();
    if parts.len() != 3 || parts[0] != "pcb1" || parts[1] != witness {
        return Err(MachineError::new(
            ErrorKind::StaleState,
            "planned correspondence batch continuation does not match the retained authority or request",
            true,
        ));
    }
    parts[2].parse::<usize>().map_err(|_| {
        MachineError::new(
            ErrorKind::InvalidInput,
            "planned correspondence batch continuation has an invalid offset",
            true,
        )
        .with_detail("continuation", continuation)
    })
}

fn explanation_items(
    records: &[V6Record],
    change_records: &[ElementChangeLedgerRecord],
    reconciliation_revision_id: &str,
    detail: WorkflowDetail,
) -> Result<Vec<WorkflowItem>, MachineError> {
    let reconciliation = records
        .iter()
        .find_map(|record| match record {
            V6Record::Reconciliation(value)
                if value.revision_id.as_str() == reconciliation_revision_id =>
            {
                Some(value)
            }
            _ => None,
        })
        .ok_or_else(|| {
            MachineError::new(
                ErrorKind::NotFound,
                format!(
                    "reconciliation revision {reconciliation_revision_id:?} is absent from the selected retained v6 authority; bare reconcile does not retain generated revisions"
                ),
                false,
            )
            .with_detail("reconciliation_revision_id", reconciliation_revision_id)
            .with_detail("selected_authority", "retained_v6_records")
            .with_detail("bare_reconcile_retains_results", "false")
            .with_detail(
                "supported_follow_up",
                "elements-rust reconcile --explainable; elements-rust explain <RECONCILIATION_REVISION_ID> --from <BUNDLE>",
            )
        })?;
    let mut items = vec![
        WorkflowItem::Explanation(format!(
            "{}: {} ({})",
            format!("{:?}", reconciliation.state).to_lowercase(),
            reconciliation.message,
            reconciliation.subcode
        )),
        WorkflowItem::Reconciliation(reconciliation.clone()),
    ];
    if detail == WorkflowDetail::Concise {
        return Ok(items);
    }
    let correspondence_ids = reconciliation
        .endpoint_correspondence_revision_ids
        .iter()
        .map(V6Identity::as_str)
        .collect::<BTreeSet<_>>();
    let observed_ids = reconciliation
        .observed_record_revision_ids
        .iter()
        .map(V6Identity::as_str)
        .collect::<BTreeSet<_>>();
    let definition_ids = reconciliation
        .relationship_definition_revision_ids
        .iter()
        .map(V6Identity::as_str)
        .collect::<BTreeSet<_>>();
    let coverage_ids = reconciliation
        .coverage_revision_ids
        .iter()
        .map(V6Identity::as_str)
        .collect::<BTreeSet<_>>();
    for record in records {
        match record {
            V6Record::PlannedAssertion(value)
                if value.id == reconciliation.planned_assertion_revision_id =>
            {
                items.push(WorkflowItem::PlannedAssertion(value.clone()));
            }
            V6Record::Correspondence(value)
                if correspondence_ids.contains(value.revision_id.as_str()) =>
            {
                items.push(WorkflowItem::Correspondence(value.clone()));
            }
            V6Record::ObservedElement(value)
                if observed_ids.contains(value.revision_id.as_str()) =>
            {
                items.push(WorkflowItem::ObservedElement(value.clone()));
            }
            V6Record::ObservedRelationship(value)
                if observed_ids.contains(value.revision_id.as_str()) =>
            {
                items.push(WorkflowItem::ObservedRelationship(value.clone()));
            }
            V6Record::RelationshipType(value) if definition_ids.contains(value.id.as_str()) => {
                items.push(WorkflowItem::RelationshipDefinition(value.clone()));
            }
            V6Record::ObservationCoverage(value)
                if coverage_ids.contains(value.revision_id.as_str()) =>
            {
                items.push(WorkflowItem::Coverage(value.clone()));
            }
            _ => {}
        }
    }
    items.extend(reconciliation_change_items(change_records, reconciliation));
    Ok(items)
}

fn reconciliation_change_items(
    change_records: &[ElementChangeLedgerRecord],
    reconciliation: &ReconciliationRecord,
) -> Vec<WorkflowItem> {
    let matching_change_ids = change_records
        .iter()
        .filter_map(|record| match record {
            ElementChangeLedgerRecord::Change(change)
                if change.reconciliation_anchors().iter().any(|anchor| {
                    anchor.reconciliation_revision_id == reconciliation.revision_id
                        && anchor.reconciliation_content_witness == reconciliation.content_witness
                }) =>
            {
                Some(change.change_id().clone())
            }
            ElementChangeLedgerRecord::Change(_) | ElementChangeLedgerRecord::Amendment(_) => None,
        })
        .collect::<BTreeSet<_>>();
    change_records
        .iter()
        .filter(|record| match record {
            ElementChangeLedgerRecord::Change(change) => {
                matching_change_ids.contains(change.change_id())
            }
            ElementChangeLedgerRecord::Amendment(amendment) => {
                matching_change_ids.contains(amendment.target_change_id())
            }
        })
        .cloned()
        .map(WorkflowItem::ElementChange)
        .collect()
}

fn lens_items(
    records: &[V6Record],
    lens_id: &str,
    detail: WorkflowDetail,
) -> Result<Vec<WorkflowItem>, MachineError> {
    let mut retained = records
        .iter()
        .filter_map(|record| match record {
            V6Record::LensDefinition(value) if value.lens_id.as_str() == lens_id => {
                Some(value.clone())
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    retained.extend(
        core_lenses()
            .into_iter()
            .filter(|definition| definition.lens_id.as_str() == lens_id),
    );
    retained.sort_by(|left, right| {
        left.revision
            .cmp(&right.revision)
            .then_with(|| left.content_witness.cmp(&right.content_witness))
    });
    let lens = retained.last().ok_or_else(|| {
        MachineError::new(
            ErrorKind::NotFound,
            format!("unknown lens {lens_id:?}"),
            false,
        )
    })?;
    let projection = SemanticGraph::from_records(records).project(lens);
    let mut items = vec![
        WorkflowItem::LensDefinition(lens.clone()),
        WorkflowItem::Explanation(format!(
            "lens projects {} elements, {} relationships, {} coverage records, and {} diagnostics",
            projection.elements.len(),
            projection.relationships.len(),
            projection.coverage.len(),
            projection.diagnostics.len()
        )),
    ];
    if detail == WorkflowDetail::Concise {
        return Ok(items);
    }
    for observations in projection.elements.into_values() {
        items.extend(observations.into_iter().map(WorkflowItem::ObservedElement));
    }
    let definition_type_ids = projection
        .relationships
        .iter()
        .map(|relationship| relationship.relationship_type_id.as_str())
        .map(str::to_owned)
        .collect::<BTreeSet<String>>();
    items.extend(
        projection
            .relationships
            .into_iter()
            .map(WorkflowItem::ObservedRelationship),
    );
    items.extend(projection.coverage.into_iter().map(WorkflowItem::Coverage));
    items.extend(records.iter().filter_map(|record| match record {
        V6Record::RelationshipType(value)
            if definition_type_ids.contains(value.relationship_type_id.as_str()) =>
        {
            Some(WorkflowItem::RelationshipDefinition(value.clone()))
        }
        _ => None,
    }));
    Ok(items)
}

fn page_items(
    items: Vec<WorkflowItem>,
    request: &WorkflowPageRequest,
    operation: WorkflowOperation,
    source_content_witness: &str,
    request_content_witness: &str,
) -> Result<(Vec<WorkflowItem>, WorkflowPage, Vec<WorkflowOmission>), MachineError> {
    let total = items.len();
    let offset = decode_continuation(
        request.continuation.as_deref(),
        operation,
        source_content_witness,
        request_content_witness,
    )?;
    if offset > total {
        return Err(MachineError::new(
            ErrorKind::StaleState,
            "workflow continuation is beyond the current result collection",
            true,
        )
        .with_detail("offset", offset.to_string())
        .with_detail("total", total.to_string()));
    }
    let mut page_items = Vec::new();
    let mut item_bytes: usize = 0;
    for item in items.into_iter().skip(offset).take(request.limit) {
        let bytes = serde_json::to_vec(&item)
            .map_err(|error| internal(format!("serialize workflow item: {error}")))?
            .len();
        let prospective_bytes = item_bytes.saturating_add(bytes);
        if prospective_bytes > request.max_bytes
            || approximate_tokens(prospective_bytes) > request.max_tokens
        {
            if page_items.is_empty() {
                return Err(invalid("workflow budget is too small for the next result")
                    .with_detail("required_item_bytes", bytes.to_string())
                    .with_detail(
                        "required_item_tokens",
                        approximate_tokens(bytes).to_string(),
                    ));
            }
            break;
        }
        item_bytes = prospective_bytes;
        page_items.push(item);
    }
    let returned = page_items.len();
    let next_offset = offset + returned;
    let has_more = next_offset < total;
    let continuation = has_more.then(|| {
        encode_continuation(
            operation,
            source_content_witness,
            request_content_witness,
            next_offset,
        )
    });
    let omissions = has_more
        .then(|| WorkflowOmission {
            reason: "bounded_page",
            record_type: "workflow_item",
            count: total - next_offset,
            follow_up: continuation.clone(),
        })
        .into_iter()
        .collect();
    Ok((
        page_items,
        WorkflowPage {
            offset,
            returned,
            total,
            returned_bytes: 0,
            approximate_tokens: 0,
            has_more,
            continuation,
        },
        omissions,
    ))
}

fn enforce_response_budget(
    response: &mut WorkflowResponse,
    request: &WorkflowPageRequest,
    operation: WorkflowOperation,
    request_content_witness: &str,
    detail: WorkflowDetail,
    envelope_overhead_bytes: usize,
) -> Result<(), MachineError> {
    loop {
        settle_response_accounting(response, envelope_overhead_bytes)?;
        if response.page.returned_bytes <= request.max_bytes
            && response.page.approximate_tokens <= request.max_tokens
        {
            return Ok(());
        }
        if response.items.pop().is_none() {
            return Err(
                invalid("workflow budget is too small for the response envelope")
                    .with_detail("required_bytes", response.page.returned_bytes.to_string())
                    .with_detail(
                        "required_tokens",
                        response.page.approximate_tokens.to_string(),
                    ),
            );
        }
        response.page.returned = response.items.len();
        let next_offset = response.page.offset + response.page.returned;
        response.page.has_more = next_offset < response.page.total;
        response.page.continuation = response.page.has_more.then(|| {
            encode_continuation(
                operation,
                &response.source_content_witness,
                request_content_witness,
                next_offset,
            )
        });
        response.retrieval_trace = if detail == WorkflowDetail::Expert {
            retrieval_trace(&response.items)
        } else {
            Vec::new()
        };
        response
            .omissions
            .retain(|item| item.reason != "bounded_page");
        if response.page.has_more {
            response.omissions.push(WorkflowOmission {
                reason: "bounded_page",
                record_type: "workflow_item",
                count: response.page.total - next_offset,
                follow_up: response.page.continuation.clone(),
            });
        }
    }
}

fn settle_response_accounting(
    response: &mut WorkflowResponse,
    envelope_overhead_bytes: usize,
) -> Result<(), MachineError> {
    response.page.returned_bytes = 0;
    response.page.approximate_tokens = 0;
    for _ in 0..8 {
        let bytes = serde_json::to_vec(response)
            .map_err(|error| internal(format!("serialize workflow response: {error}")))?
            .len()
            .saturating_add(envelope_overhead_bytes);
        let tokens = approximate_tokens(bytes);
        if response.page.returned_bytes == bytes && response.page.approximate_tokens == tokens {
            return Ok(());
        }
        response.page.returned_bytes = bytes;
        response.page.approximate_tokens = tokens;
    }
    Err(internal("workflow response accounting did not converge"))
}

fn encode_continuation(
    operation: WorkflowOperation,
    source_content_witness: &str,
    request_content_witness: &str,
    offset: usize,
) -> String {
    format!(
        "wf1.{}.{}.{}.{}",
        operation.as_str(),
        source_content_witness.trim_start_matches("sha256:"),
        request_content_witness.trim_start_matches("sha256:"),
        offset
    )
}

fn decode_continuation(
    continuation: Option<&str>,
    operation: WorkflowOperation,
    source_content_witness: &str,
    request_content_witness: &str,
) -> Result<usize, MachineError> {
    let Some(continuation) = continuation else {
        return Ok(0);
    };
    let parts = continuation.split('.').collect::<Vec<_>>();
    let valid_prefix = parts.len() == 5
        && parts[0] == "wf1"
        && parts[1] == operation.as_str()
        && parts[2] == source_content_witness.trim_start_matches("sha256:")
        && parts[3] == request_content_witness.trim_start_matches("sha256:");
    if !valid_prefix {
        return Err(MachineError::new(
            ErrorKind::StaleState,
            "workflow continuation does not match the operation, inputs, role, detail, or source set",
            true,
        ));
    }
    parts[4].parse::<usize>().map_err(|_| {
        invalid("workflow continuation has an invalid offset")
            .with_detail("continuation", continuation)
    })
}

const fn approximate_tokens(bytes: usize) -> usize {
    bytes.saturating_add(3) / 4
}

fn retrieval_trace(items: &[WorkflowItem]) -> Vec<RetrievalTrace> {
    let mut traces = items
        .iter()
        .filter_map(direct_retrieval_trace)
        .collect::<Vec<_>>();
    traces.extend(items.iter().filter_map(derived_retrieval_trace));
    traces.sort_by(|left, right| {
        left.record_type
            .cmp(right.record_type)
            .then_with(|| left.record_id.cmp(&right.record_id))
            .then_with(|| left.revision_id.cmp(&right.revision_id))
    });
    traces.dedup();
    traces
}

fn direct_retrieval_trace(item: &WorkflowItem) -> Option<RetrievalTrace> {
    if matches!(item, WorkflowItem::ConciseReconciliationProjection(_)) {
        return None;
    }
    let (record_type, record_id, revision_id, content_witness) = match item {
        WorkflowItem::PlannedAssertion(value) => Some((
            "planned_architecture_assertion",
            value.assertion_id.as_str(),
            value.id.as_str(),
            value.content_witness.as_str(),
        )),
        WorkflowItem::RelationshipDefinition(value) => Some((
            "relationship_type_definition",
            value.relationship_type_id.as_str(),
            value.id.as_str(),
            value.content_witness.as_str(),
        )),
        WorkflowItem::LensDefinition(value) => Some((
            "lens_definition",
            value.lens_id.as_str(),
            value.id.as_str(),
            value.content_witness.as_str(),
        )),
        WorkflowItem::ObservedElement(value) => Some((
            "observed_element",
            value.id.as_str(),
            value.revision_id.as_str(),
            value.content_witness.as_str(),
        )),
        WorkflowItem::ObservedRelationship(value) => Some((
            "observed_relationship",
            value.id.as_str(),
            value.revision_id.as_str(),
            value.content_witness.as_str(),
        )),
        WorkflowItem::Coverage(value) => Some((
            "observation_coverage",
            value.coverage_id.as_str(),
            value.revision_id.as_str(),
            value.content_witness.as_str(),
        )),
        WorkflowItem::Correspondence(value) => Some((
            "correspondence_revision",
            value.correspondence_id.as_str(),
            value.revision_id.as_str(),
            value.content_witness.as_str(),
        )),
        WorkflowItem::Reconciliation(value) => Some((
            "reconciliation",
            value.reconciliation_id.as_str(),
            value.revision_id.as_str(),
            value.content_witness.as_str(),
        )),
        WorkflowItem::ReconciliationProjection(value) => Some((
            "reconciliation_preview",
            value.record.reconciliation_id.as_str(),
            value.record.revision_id.as_str(),
            value.record.content_witness.as_str(),
        )),
        WorkflowItem::PlannedCorrespondenceResolution(value) => Some((
            "planned_correspondence_revision",
            value.resolved.planned_correspondence_id.as_str(),
            value.planned_correspondence_revision_id.as_str(),
            value.planned_correspondence_witness.as_str(),
        )),
        WorkflowItem::ArchitectureProjection(_)
        | WorkflowItem::ConciseReconciliationProjection(_)
        | WorkflowItem::ElementChange(_)
        | WorkflowItem::ArchitectureProposalPreview(_)
        | WorkflowItem::Explanation(_) => None,
    }?;
    Some(RetrievalTrace {
        record_type,
        record_id: record_id.to_owned(),
        revision_id: revision_id.to_owned(),
        content_witness: content_witness.to_owned(),
    })
}

fn derived_retrieval_trace(item: &WorkflowItem) -> Option<RetrievalTrace> {
    match item {
        WorkflowItem::ElementChange(value) => {
            let bytes = serde_json::to_vec(value).ok()?;
            Some(RetrievalTrace {
                record_type: "causal_element_change_metadata",
                record_id: value.native_id().to_owned(),
                revision_id: value.native_id().to_owned(),
                content_witness: domain_witness(b"elements.workflow.change-record/v1\0", &bytes),
            })
        }
        _ => None,
    }
}

fn domain_witness(domain: &[u8], bytes: &[u8]) -> String {
    let mut digest = Sha256::new();
    digest.update(domain);
    digest.update(bytes);
    format!("sha256:{:x}", digest.finalize())
}

fn unified_source_content_witness(
    v6_witness: &str,
    planned: &[PlannedCorrespondenceRevision],
) -> Result<String, MachineError> {
    if planned.is_empty() {
        return Ok(v6_witness.to_owned());
    }
    let bytes = serde_json::to_vec(&(v6_witness, planned))
        .map_err(|error| internal(format!("serialize unified source witness: {error}")))?;
    Ok(domain_witness(
        b"elements.reconciliation.unified-source/1\0",
        &bytes,
    ))
}

fn item_sort_key(item: &WorkflowItem) -> (u8, String, String) {
    match item {
        WorkflowItem::ArchitectureProjection(value) => {
            (0, value.id.clone(), value.display_name.clone())
        }
        WorkflowItem::PlannedAssertion(value) => {
            (3, value.assertion_id.to_string(), value.id.to_string())
        }
        WorkflowItem::ArchitectureProposalPreview(value) => (
            4,
            value.proposal.assertion_id.to_string(),
            value.proposal.id.to_string(),
        ),
        WorkflowItem::Correspondence(value) => (
            5,
            value.correspondence_id.to_string(),
            value.revision_id.to_string(),
        ),
        WorkflowItem::Reconciliation(value) => (
            6,
            value.reconciliation_id.to_string(),
            value.revision_id.to_string(),
        ),
        WorkflowItem::ReconciliationProjection(value) => (
            6,
            value.record.reconciliation_id.to_string(),
            value.record.revision_id.to_string(),
        ),
        WorkflowItem::ConciseReconciliationProjection(value) => (
            6,
            value.reconciliation_revision_id.to_string(),
            value.planned_assertion_revision_id.to_string(),
        ),
        WorkflowItem::PlannedCorrespondenceResolution(value) => (
            7,
            value.resolved.planned_correspondence_id.to_string(),
            value.planned_correspondence_revision_id.to_string(),
        ),
        WorkflowItem::ObservedElement(value) => {
            (8, value.id.to_string(), value.revision_id.to_string())
        }
        WorkflowItem::ObservedRelationship(value) => {
            (9, value.id.to_string(), value.revision_id.to_string())
        }
        WorkflowItem::RelationshipDefinition(value) => (
            10,
            value.relationship_type_id.to_string(),
            value.id.to_string(),
        ),
        WorkflowItem::Coverage(value) => (
            11,
            value.coverage_id.to_string(),
            value.revision_id.to_string(),
        ),
        WorkflowItem::LensDefinition(value) => {
            (12, value.lens_id.to_string(), value.id.to_string())
        }
        WorkflowItem::ElementChange(value) => (13, value.native_id().to_owned(), String::new()),
        WorkflowItem::Explanation(value) => (14, value.clone(), String::new()),
    }
}

fn current_assertions(records: &[V6Record]) -> Vec<&PlannedArchitectureAssertion> {
    let maximum = records
        .iter()
        .filter_map(|record| match record {
            V6Record::PlannedAssertion(value) => {
                Some((value.assertion_id.as_str(), value.revision))
            }
            _ => None,
        })
        .fold(
            BTreeMap::<&str, u64>::new(),
            |mut result, (id, revision)| {
                result
                    .entry(id)
                    .and_modify(|current| *current = (*current).max(revision))
                    .or_insert(revision);
                result
            },
        );
    let mut current = records
        .iter()
        .filter_map(|record| match record {
            V6Record::PlannedAssertion(value)
                if maximum.get(value.assertion_id.as_str()) == Some(&value.revision) =>
            {
                Some(value)
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    current.sort_by(|left, right| {
        left.assertion_id
            .cmp(&right.assertion_id)
            .then_with(|| left.id.cmp(&right.id))
            .then_with(|| left.content_witness.cmp(&right.content_witness))
    });
    current
}

fn current_observed_elements(records: &[V6Record]) -> Vec<&ObservedElementRecord> {
    let mut by_id = BTreeMap::<&str, &ObservedElementRecord>::new();
    for value in records.iter().filter_map(|record| match record {
        V6Record::ObservedElement(value) => Some(value),
        _ => None,
    }) {
        by_id
            .entry(value.id.as_str())
            .and_modify(|current| {
                if (
                    value.recorded_at.as_str(),
                    value.revision_id.as_str(),
                    value.content_witness.as_str(),
                ) > (
                    current.recorded_at.as_str(),
                    current.revision_id.as_str(),
                    current.content_witness.as_str(),
                ) {
                    *current = value;
                }
            })
            .or_insert(value);
    }
    by_id.into_values().collect()
}

fn current_observed_relationships(records: &[V6Record]) -> Vec<&ObservedRelationshipRecord> {
    let mut by_id = BTreeMap::<&str, &ObservedRelationshipRecord>::new();
    for value in records.iter().filter_map(|record| match record {
        V6Record::ObservedRelationship(value) => Some(value),
        _ => None,
    }) {
        by_id
            .entry(value.id.as_str())
            .and_modify(|current| {
                if (
                    value.recorded_at.as_str(),
                    value.revision_id.as_str(),
                    value.content_witness.as_str(),
                ) > (
                    current.recorded_at.as_str(),
                    current.revision_id.as_str(),
                    current.content_witness.as_str(),
                ) {
                    *current = value;
                }
            })
            .or_insert(value);
    }
    by_id.into_values().collect()
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum ContainmentPath {
    Found(Vec<String>),
    Missing,
    Indeterminate,
}

#[derive(Default)]
struct ObservedContainmentGraph {
    parents: BTreeMap<String, BTreeSet<String>>,
    uncertain_children: BTreeSet<String>,
    relationship_witnesses: BTreeMap<String, Vec<ContentWitness>>,
}

fn containment_path(
    descendant: &str,
    ancestor: &str,
    parents: &BTreeMap<String, BTreeSet<String>>,
    uncertain_children: &BTreeSet<String>,
    visiting: &mut BTreeSet<String>,
) -> ContainmentPath {
    if descendant == ancestor {
        return ContainmentPath::Found(vec![ancestor.to_owned()]);
    }
    if !visiting.insert(descendant.to_owned()) {
        return ContainmentPath::Indeterminate;
    }
    if uncertain_children.contains(descendant) {
        visiting.remove(descendant);
        return ContainmentPath::Indeterminate;
    }
    let result = match parents.get(descendant) {
        None => ContainmentPath::Missing,
        Some(candidates) if candidates.len() != 1 => ContainmentPath::Indeterminate,
        Some(candidates) => {
            let parent = candidates.first().expect("one parent");
            match containment_path(parent, ancestor, parents, uncertain_children, visiting) {
                ContainmentPath::Found(mut path) => {
                    path.push(descendant.to_owned());
                    ContainmentPath::Found(path)
                }
                other => other,
            }
        }
    };
    visiting.remove(descendant);
    result
}

fn intent_containment_parents(
    assertions: &[&PlannedArchitectureAssertion],
    applicability: &ApplicabilityContext,
) -> (
    BTreeMap<String, BTreeSet<String>>,
    BTreeMap<String, BTreeSet<String>>,
) {
    let mut parents = BTreeMap::<String, BTreeSet<String>>::new();
    let mut descendant_ancestors = BTreeMap::<String, BTreeSet<String>>::new();
    for assertion in assertions {
        if let PlannedAssertionTarget::Placement {
            ancestor,
            descendant,
            match_semantics,
            ..
        } = &assertion.target
            && assertion.lifecycle == AssertionLifecycle::Accepted
            && applicability_match(&assertion.applicability, applicability)
                == ApplicabilityMatch::Applicable
            && let (Some(child), Some(parent)) = (
                endpoint_planned_id(descendant),
                endpoint_planned_id(ancestor),
            )
        {
            match match_semantics {
                PlacementMatch::Direct => &mut parents,
                PlacementMatch::DescendantPath => &mut descendant_ancestors,
            }
            .entry(child.to_owned())
            .or_default()
            .insert(parent.to_owned());
        }
    }
    for assertion in assertions {
        let PlannedAssertionTarget::Relationship {
            source,
            target,
            relationship_type_id,
            strength: AssertionStrength::Required,
            match_semantics: RelationshipMatch::Direct,
            ..
        } = &assertion.target
        else {
            continue;
        };
        if !matches!(assertion.lifecycle, AssertionLifecycle::Accepted)
            || relationship_type_id
                .as_ref()
                .is_none_or(|value| value.as_str() != "elements.core/semantic_member_of")
        {
            continue;
        }
        if applicability_match(&assertion.applicability, applicability)
            != ApplicabilityMatch::Applicable
        {
            continue;
        }
        if let (Some(child), Some(parent)) =
            (endpoint_planned_id(source), endpoint_planned_id(target))
        {
            parents
                .entry(child.to_owned())
                .or_default()
                .insert(parent.to_owned());
        }
    }
    (parents, descendant_ancestors)
}

fn observed_source_containment_graph(
    records: &[V6Record],
    snapshot: &SnapshotWitness,
    applicability: &ApplicabilityContext,
) -> ObservedContainmentGraph {
    let mut graph = ObservedContainmentGraph::default();
    for relationship in current_observed_relationships(records)
        .into_iter()
        .filter(|relationship| {
            relationship.relationship_type_id.as_str() == "elements.core/source_contains"
                && relationship.snapshot == *snapshot
        })
    {
        let child = relationship.target_element_id.to_string();
        match applicability_match(&relationship.applicability, applicability) {
            ApplicabilityMatch::Applicable => {
                graph
                    .parents
                    .entry(child.clone())
                    .or_default()
                    .insert(relationship.source_element_id.to_string());
                graph
                    .relationship_witnesses
                    .entry(child)
                    .or_default()
                    .push(relationship.content_witness.clone());
            }
            ApplicabilityMatch::Indeterminate => {
                graph.uncertain_children.insert(child);
            }
            ApplicabilityMatch::Incompatible => {}
        }
    }
    graph
}

#[allow(clippy::if_not_else, clippy::too_many_lines)]
fn containment_shape_report(
    records: &[V6Record],
    assertions: &[&PlannedArchitectureAssertion],
    correspondences: &BTreeMap<&str, &CorrespondenceRevision>,
    observed_by_id: &BTreeMap<&str, &ObservedElementRecord>,
    observed_to_unit: &BTreeMap<&str, V6Identity>,
    applicability: &ApplicabilityContext,
    snapshot: &SnapshotWitness,
) -> elements_schema::IntentScaffoldContainmentShapeReport {
    let (intent_parents, intent_descendant_ancestors) =
        intent_containment_parents(assertions, applicability);
    let observed_graph = observed_source_containment_graph(records, snapshot, applicability);
    let mut findings = Vec::new();
    let mut evaluated_count = 0_u32;
    let mut unbound_count = 0_u32;
    let mut matched_count = 0_u32;
    let mut extra_scaffold_depth_count = 0_u32;
    let mut shallower_scaffold_depth_count = 0_u32;
    let mut unmatched_count = 0_u32;
    let mut indeterminate_count = 0_u32;

    let assertions_by_id = assertions
        .iter()
        .map(|assertion| (assertion.assertion_id.as_str(), *assertion))
        .collect::<BTreeMap<_, _>>();

    let rooted =
        elements_core::intent_set::analyze_rooted_intent_set_heads(assertions, applicability);
    let intent_root = (rooted.valid && rooted.roots.len() == 1)
        .then(|| rooted.roots.first())
        .flatten()
        .and_then(|id| assertions_by_id.get(id.as_str()).copied());

    let observed_elements = current_observed_elements(records);
    let mut current_observed_roots = Vec::new();
    let mut stale_observed_roots = 0_usize;
    let mut uncertain_observed_roots = 0_usize;
    for observed in observed_elements
        .iter()
        .filter(|observed| observed.element_kind.as_str() == "codebase")
    {
        match applicability_match(&observed.applicability, applicability) {
            ApplicabilityMatch::Applicable if observed.snapshot == *snapshot => {
                current_observed_roots.push(*observed);
            }
            ApplicabilityMatch::Applicable => stale_observed_roots += 1,
            ApplicabilityMatch::Indeterminate if observed.snapshot == *snapshot => {
                uncertain_observed_roots += 1;
            }
            ApplicabilityMatch::Indeterminate | ApplicabilityMatch::Incompatible => {}
        }
    }
    current_observed_roots.sort_by(|left, right| left.id.cmp(&right.id));

    let mut root_binding_status = match rooted.applicability {
        elements_core::intent_set::IntentSetApplicability::Indeterminate => {
            elements_schema::IntentScaffoldRootBindingStatus::IndeterminateApplicability
        }
        elements_core::intent_set::IntentSetApplicability::Incompatible => {
            elements_schema::IntentScaffoldRootBindingStatus::NotApplicable
        }
        elements_core::intent_set::IntentSetApplicability::Applicable => match rooted.lifecycle {
            elements_core::intent_set::IntentSetLifecycle::Rootless
            | elements_core::intent_set::IntentSetLifecycle::Empty => {
                elements_schema::IntentScaffoldRootBindingStatus::RootlessIntent
            }
            elements_core::intent_set::IntentSetLifecycle::MultipleRoots => {
                elements_schema::IntentScaffoldRootBindingStatus::MultipleIntentRoots
            }
            elements_core::intent_set::IntentSetLifecycle::Invalid => {
                elements_schema::IntentScaffoldRootBindingStatus::InvalidIntentSet
            }
            elements_core::intent_set::IntentSetLifecycle::Concrete => {
                elements_schema::IntentScaffoldRootBindingStatus::Bound
            }
        },
    };
    if root_binding_status == elements_schema::IntentScaffoldRootBindingStatus::Bound {
        root_binding_status = if uncertain_observed_roots > 0 {
            elements_schema::IntentScaffoldRootBindingStatus::IndeterminateApplicability
        } else if current_observed_roots.len() > 1 {
            elements_schema::IntentScaffoldRootBindingStatus::AmbiguousObservedRoot
        } else if current_observed_roots.is_empty() && stale_observed_roots > 0 {
            elements_schema::IntentScaffoldRootBindingStatus::StaleObservedRoot
        } else if current_observed_roots.is_empty() {
            elements_schema::IntentScaffoldRootBindingStatus::MissingObservedRoot
        } else {
            elements_schema::IntentScaffoldRootBindingStatus::Bound
        };
    }
    let observed_root = (root_binding_status
        == elements_schema::IntentScaffoldRootBindingStatus::Bound)
        .then(|| current_observed_roots.first().copied())
        .flatten();

    for assertion in assertions
        .iter()
        .filter(|assertion| assertion.lifecycle == AssertionLifecycle::Accepted)
        .filter(|assertion| {
            matches!(
                assertion.target,
                PlannedAssertionTarget::Node {
                    direct_realization: elements_schema::DirectRealization::Required
                        | elements_schema::DirectRealization::Permitted,
                    ..
                }
            )
        })
        .filter(|assertion| {
            !matches!(
                &assertion.target,
                PlannedAssertionTarget::Node { element_kind, .. }
                    if element_kind.as_str() == elements_core::intent_set::SEMANTIC_CODEBASE_KIND
            )
        })
    {
        if applicability_match(&assertion.applicability, applicability)
            == ApplicabilityMatch::Incompatible
        {
            continue;
        }
        let correspondence = correspondences.get(assertion.id.as_str()).copied();
        let selected = correspondence.and_then(|value| value.selected_primary_element_id.as_ref());
        let observed = selected.and_then(|id| observed_by_id.get(id.as_str()).copied());
        let scaffold_unit_id = selected
            .and_then(|id| observed_to_unit.get(id.as_str()))
            .cloned();
        let mut evidence_witnesses = correspondence
            .into_iter()
            .map(|value| value.content_witness.clone())
            .collect::<Vec<_>>();
        if let Some(value) = observed {
            evidence_witnesses.push(value.content_witness.clone());
        }
        evidence_witnesses.push(snapshot.content_witness.clone());
        evidence_witnesses.sort();
        evidence_witnesses.dedup();

        if let Some(root) = intent_root {
            evidence_witnesses.push(root.content_witness.clone());
        }
        if let Some(root) = observed_root {
            evidence_witnesses.push(root.content_witness.clone());
        }
        let mut raw_intent_path = Vec::new();
        let mut raw_observed_path = Vec::new();
        let mut normalized_intent_path = Vec::new();
        let mut normalized_observed_path = Vec::new();
        let mut raw_intent_depth = None;
        let mut raw_observed_depth = None;
        let mut normalized_intent_depth = None;
        let mut normalized_observed_depth = None;
        let (status, rationale) = if root_binding_status
            != elements_schema::IntentScaffoldRootBindingStatus::Bound
        {
            unbound_count = unbound_count.saturating_add(1);
            (
                elements_schema::IntentScaffoldContainmentShapeStatus::Indeterminate,
                match root_binding_status {
                    elements_schema::IntentScaffoldRootBindingStatus::RootlessIntent =>
                        "rationale:containment-shape-rootless-intent",
                    elements_schema::IntentScaffoldRootBindingStatus::MultipleIntentRoots =>
                        "rationale:containment-shape-multiple-intent-roots",
                    elements_schema::IntentScaffoldRootBindingStatus::InvalidIntentSet =>
                        "rationale:containment-shape-invalid-intent-set",
                    elements_schema::IntentScaffoldRootBindingStatus::MissingObservedRoot =>
                        "rationale:containment-shape-missing-observed-root",
                    elements_schema::IntentScaffoldRootBindingStatus::AmbiguousObservedRoot =>
                        "rationale:containment-shape-ambiguous-observed-root",
                    elements_schema::IntentScaffoldRootBindingStatus::StaleObservedRoot =>
                        "rationale:containment-shape-stale-observed-root",
                    elements_schema::IntentScaffoldRootBindingStatus::IncompleteObservedEvidence =>
                        "rationale:containment-shape-incomplete-observed-root-evidence",
                    elements_schema::IntentScaffoldRootBindingStatus::IndeterminateApplicability =>
                        "rationale:containment-shape-indeterminate-root-applicability",
                    elements_schema::IntentScaffoldRootBindingStatus::NotApplicable =>
                        "rationale:containment-shape-root-not-applicable",
                    elements_schema::IntentScaffoldRootBindingStatus::UnsupportedObservedRoot =>
                        "rationale:containment-shape-unsupported-observed-root",
                    elements_schema::IntentScaffoldRootBindingStatus::Bound => unreachable!(),
                },
            )
        } else {
            match correspondence {
                None => (
                    elements_schema::IntentScaffoldContainmentShapeStatus::Unmatched,
                    "rationale:containment-shape-no-correspondence",
                ),
                Some(value)
                    if value.snapshot != *snapshot
                        || value.ambiguous
                        || applicability_match(&value.applicability, applicability)
                            != ApplicabilityMatch::Applicable =>
                {
                    (
                        elements_schema::IntentScaffoldContainmentShapeStatus::Indeterminate,
                        "rationale:containment-shape-stale-or-ambiguous",
                    )
                }
                Some(_) if selected.is_none() || observed.is_none() => (
                    elements_schema::IntentScaffoldContainmentShapeStatus::Unmatched,
                    "rationale:containment-shape-no-selected-observed-node",
                ),
                Some(_)
                    if observed.is_some_and(|value| {
                        value.snapshot != *snapshot
                            || applicability_match(&value.applicability, applicability)
                                != ApplicabilityMatch::Applicable
                    }) =>
                {
                    (
                        elements_schema::IntentScaffoldContainmentShapeStatus::Indeterminate,
                        "rationale:containment-shape-observed-evidence-not-current",
                    )
                }
                Some(_) => {
                    let selected_id = selected.expect("selected observed node").as_str();
                    let root = intent_root.expect("bound intent root");
                    let scaffold_root = observed_root.expect("bound observed root");
                    let flexible_depth = intent_descendant_ancestors
                        .get(assertion.assertion_id.as_str())
                        .is_some_and(|ancestors| ancestors.len() == 1);
                    let intent_path = containment_path(
                        assertion.assertion_id.as_str(),
                        root.assertion_id.as_str(),
                        &intent_parents,
                        &BTreeSet::new(),
                        &mut BTreeSet::new(),
                    );
                    let observed_path = containment_path(
                        selected_id,
                        scaffold_root.id.as_str(),
                        &observed_graph.parents,
                        &observed_graph.uncertain_children,
                        &mut BTreeSet::new(),
                    );
                    if selected_id == scaffold_root.id.as_str() {
                        (
                            elements_schema::IntentScaffoldContainmentShapeStatus::Indeterminate,
                            "rationale:containment-shape-descendant-is-observed-root",
                        )
                    } else {
                        match (intent_path, observed_path) {
                        (
                            ContainmentPath::Found(intent_path),
                            ContainmentPath::Found(observed_path),
                        ) => {
                            raw_intent_depth = Some(
                                u32::try_from(intent_path.len().saturating_sub(1))
                                    .expect("containment path depth is bounded"),
                            );
                            raw_observed_depth = Some(
                                u32::try_from(observed_path.len().saturating_sub(1))
                                    .expect("containment path depth is bounded"),
                            );
                            raw_intent_path = intent_path
                                .iter()
                                .map(|value| {
                                    V6Identity::new(value.clone()).expect("intent ID is valid")
                                })
                                .collect();
                            raw_observed_path = observed_path
                                .iter()
                                .map(|value| {
                                    V6Identity::new(value.clone()).expect("observed ID is valid")
                                })
                                .collect();
                            normalized_intent_path.clone_from(&raw_intent_path);
                            normalized_observed_path.clone_from(&raw_observed_path);
                            normalized_intent_depth = raw_intent_depth;
                            normalized_observed_depth = raw_observed_depth;
                            evaluated_count = evaluated_count.saturating_add(1);
                            for path_id in &intent_path {
                                if let Some(path_assertion) = assertions_by_id.get(path_id.as_str())
                                {
                                    evidence_witnesses.push(path_assertion.content_witness.clone());
                                }
                            }
                            for path_id in observed_path.iter().skip(1) {
                                if let Some(witnesses) =
                                    observed_graph.relationship_witnesses.get(path_id)
                                {
                                    evidence_witnesses.extend(witnesses.iter().cloned());
                                }
                            }
                            evidence_witnesses.sort();
                            evidence_witnesses.dedup();
                            if flexible_depth {
                                (
                                    elements_schema::IntentScaffoldContainmentShapeStatus::Matched,
                                    "rationale:containment-shape-descendant-path-satisfied",
                                )
                            } else {
                                match normalized_intent_depth
                                    .expect("exact intent depth")
                                    .cmp(&normalized_observed_depth.expect("observed depth"))
                                {
                                    std::cmp::Ordering::Equal => (
                                        elements_schema::IntentScaffoldContainmentShapeStatus::Matched,
                                        "rationale:containment-shape-relative-depth-equal",
                                    ),
                                    std::cmp::Ordering::Less => (
                                        elements_schema::IntentScaffoldContainmentShapeStatus::ExtraScaffoldDepth,
                                        "rationale:containment-shape-relative-extra-scaffold-levels",
                                    ),
                                    std::cmp::Ordering::Greater => (
                                        elements_schema::IntentScaffoldContainmentShapeStatus::ShallowerScaffoldDepth,
                                        "rationale:containment-shape-relative-shallower-scaffold-levels",
                                    ),
                                }
                            }
                        }
                        (ContainmentPath::Indeterminate, _)
                        | (_, ContainmentPath::Indeterminate) => (
                            elements_schema::IntentScaffoldContainmentShapeStatus::Indeterminate,
                            "rationale:containment-shape-ambiguous-or-incomplete-context",
                        ),
                        (ContainmentPath::Missing, _) | (_, ContainmentPath::Missing) => (
                            elements_schema::IntentScaffoldContainmentShapeStatus::Indeterminate,
                            "rationale:containment-shape-missing-context",
                        ),
                    }
                    }
                }
            }
        };
        match status {
            elements_schema::IntentScaffoldContainmentShapeStatus::Matched => {
                matched_count = matched_count.saturating_add(1);
            }
            elements_schema::IntentScaffoldContainmentShapeStatus::ExtraScaffoldDepth => {
                extra_scaffold_depth_count = extra_scaffold_depth_count.saturating_add(1);
            }
            elements_schema::IntentScaffoldContainmentShapeStatus::ShallowerScaffoldDepth => {
                shallower_scaffold_depth_count = shallower_scaffold_depth_count.saturating_add(1);
            }
            elements_schema::IntentScaffoldContainmentShapeStatus::Unmatched => {
                unmatched_count = unmatched_count.saturating_add(1);
            }
            elements_schema::IntentScaffoldContainmentShapeStatus::Indeterminate => {
                indeterminate_count = indeterminate_count.saturating_add(1);
            }
            elements_schema::IntentScaffoldContainmentShapeStatus::NotEvaluated => {}
        }
        if findings.len() < elements_schema::INTENT_SCAFFOLD_CONTAINMENT_SHAPE_MAX_FINDINGS as usize
        {
            findings.push(elements_schema::IntentScaffoldContainmentShapeFinding {
                status,
                intent_id: Some(assertion.assertion_id.clone()),
                intent_revision_id: Some(assertion.id.clone()),
                scaffold_unit_id,
                observed_element_id: selected.cloned(),
                intent_root_id: intent_root.map(|root| root.assertion_id.clone()),
                intent_root_revision_id: intent_root.map(|root| root.id.clone()),
                observed_root_id: observed_root.map(|root| root.id.clone()),
                observed_root_revision_id: observed_root.map(|root| root.revision_id.clone()),
                raw_intent_depth,
                raw_observed_depth,
                normalized_intent_depth,
                normalized_observed_depth,
                raw_intent_path,
                raw_observed_path,
                normalized_intent_path,
                normalized_observed_path,
                evidence_witnesses,
                rationale: V6Identity::new(rationale).expect("static rationale is valid"),
            });
        }
    }

    let considered_count = matched_count
        .saturating_add(extra_scaffold_depth_count)
        .saturating_add(shallower_scaffold_depth_count)
        .saturating_add(unmatched_count)
        .saturating_add(indeterminate_count);
    let omitted_finding_count = considered_count
        .saturating_sub(u32::try_from(findings.len()).expect("finding count is bounded"));
    let status = if considered_count == 0 {
        elements_schema::IntentScaffoldContainmentShapeStatus::NotEvaluated
    } else if indeterminate_count > 0 {
        elements_schema::IntentScaffoldContainmentShapeStatus::Indeterminate
    } else if extra_scaffold_depth_count > 0 {
        elements_schema::IntentScaffoldContainmentShapeStatus::ExtraScaffoldDepth
    } else if shallower_scaffold_depth_count > 0 {
        elements_schema::IntentScaffoldContainmentShapeStatus::ShallowerScaffoldDepth
    } else if unmatched_count > 0 {
        elements_schema::IntentScaffoldContainmentShapeStatus::Unmatched
    } else {
        elements_schema::IntentScaffoldContainmentShapeStatus::Matched
    };
    elements_schema::IntentScaffoldContainmentShapeReport {
        schema_version: elements_schema::INTENT_SCAFFOLD_CONTAINMENT_SHAPE_SCHEMA_VERSION.into(),
        status,
        root_binding_status,
        normalization_policy: elements_schema::IntentScaffoldDepthNormalizationPolicy::IdentityV1,
        evaluated_count,
        unbound_count,
        matched_count,
        extra_scaffold_depth_count,
        shallower_scaffold_depth_count,
        unmatched_count,
        indeterminate_count,
        findings,
        omitted_finding_count,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ApplicabilityMatch {
    Applicable,
    Indeterminate,
    Incompatible,
}

fn applicability_match(
    expected: &ApplicabilityContext,
    actual: &ApplicabilityContext,
) -> ApplicabilityMatch {
    if expected.project_id != actual.project_id {
        return ApplicabilityMatch::Incompatible;
    }
    let mut indeterminate = false;
    macro_rules! exact_axis {
        ($field:ident) => {
            match (&expected.$field, &actual.$field) {
                (Some(left), Some(right)) if left != right => {
                    return ApplicabilityMatch::Incompatible;
                }
                (Some(_), None) => indeterminate = true,
                (None, _) | (Some(_), Some(_)) => {}
            }
        };
    }
    exact_axis!(semantic_plane);
    exact_axis!(repository);
    exact_axis!(revision);
    exact_axis!(branch);
    exact_axis!(language);
    exact_axis!(analyzer_id);
    exact_axis!(analyzer_version);
    exact_axis!(build_profile);
    exact_axis!(build_target);
    exact_axis!(environment);
    exact_axis!(deployment_target);
    if !expected.scope_element_ids.is_empty() && actual.scope_element_ids.is_empty() {
        indeterminate = true;
    } else if !expected.scope_element_ids.is_empty()
        && !expected
            .scope_element_ids
            .iter()
            .all(|id| actual.scope_element_ids.contains(id))
    {
        return ApplicabilityMatch::Incompatible;
    }
    if indeterminate {
        ApplicabilityMatch::Indeterminate
    } else {
        ApplicabilityMatch::Applicable
    }
}

fn assertion_is_attributable(assertion: &PlannedArchitectureAssertion) -> bool {
    matches!(
        assertion.provenance.kind,
        elements_schema::V6ProvenanceKind::Declared | elements_schema::V6ProvenanceKind::Imported
    ) && assertion
        .lifecycle_decision
        .as_ref()
        .is_some_and(|decision| {
            decision.kind == elements_schema::AssertionLifecycleDecisionKind::Acceptance
        })
}

fn assertion_reference(assertion: &PlannedArchitectureAssertion) -> AssertionReference {
    AssertionReference {
        assertion_id: assertion.assertion_id.to_string(),
        revision_id: assertion.id.to_string(),
        content_witness: assertion.content_witness.to_string(),
        rationale: assertion.rationale.clone(),
    }
}

fn freshness_report(
    records: &[V6Record],
    expected_snapshot: Option<&SnapshotWitness>,
) -> WorkflowFreshnessReport {
    let current_correspondence_revision_ids = current_correspondence_revision_ids(records);
    let mut snapshot_ids = BTreeSet::new();
    let mut snapshot_witnesses = BTreeSet::new();
    let mut observation_snapshot_ids = BTreeSet::new();
    let mut observation_snapshot_witnesses = BTreeSet::new();
    let mut stale = false;
    for record in records {
        let (snapshot, is_observation) = match record {
            V6Record::ObservedElement(value) => (Some(&value.snapshot), true),
            V6Record::ObservedRelationship(value) => (Some(&value.snapshot), true),
            V6Record::ObservationCoverage(value) => (Some(&value.snapshot), true),
            V6Record::Correspondence(value)
                if current_correspondence_revision_ids.contains(value.revision_id.as_str()) =>
            {
                (Some(&value.snapshot), false)
            }
            V6Record::Reconciliation(value) => {
                stale |= value.state == ReconciliationState::Stale;
                (
                    expected_snapshot.is_none().then_some(&value.snapshot),
                    false,
                )
            }
            V6Record::PlannedAssertion(_)
            | V6Record::RelationshipType(_)
            | V6Record::Correspondence(_)
            | V6Record::LensDefinition(_) => (None, false),
        };
        if let Some(snapshot) = snapshot {
            if is_observation {
                observation_snapshot_ids.insert(snapshot.snapshot_id.to_string());
                observation_snapshot_witnesses.insert(snapshot.content_witness.to_string());
            }
            snapshot_ids.insert(snapshot.snapshot_id.to_string());
            snapshot_witnesses.insert(snapshot.content_witness.to_string());
        }
    }
    let expected_observation_is_missing = expected_snapshot.is_some_and(|expected| {
        !observation_snapshot_ids.contains(expected.snapshot_id.as_str())
            || !observation_snapshot_witnesses.contains(expected.content_witness.as_str())
    });
    let status = if snapshot_ids.len() > 1 || snapshot_witnesses.len() > 1 {
        WorkflowFreshness::Incompatible
    } else if expected_snapshot.is_some() && observation_snapshot_ids.is_empty() {
        WorkflowFreshness::Indeterminate
    } else if stale || expected_observation_is_missing {
        WorkflowFreshness::Stale
    } else if snapshot_ids.is_empty() {
        WorkflowFreshness::Indeterminate
    } else {
        WorkflowFreshness::Current
    };
    WorkflowFreshnessReport {
        status,
        snapshot_ids: snapshot_ids.into_iter().collect(),
        snapshot_witnesses: snapshot_witnesses.into_iter().collect(),
    }
}

fn authority() -> WorkflowAuthority {
    WorkflowAuthority {
        provider: "elements",
        authoritative_record_families: vec![
            "planned_architecture_assertion",
            "relationship_type_definition",
            "lens_definition",
            "observed_element",
            "observed_relationship",
            "observation_coverage",
            "correspondence_revision",
            "reconciliation",
        ],
        causal_metadata_record_families: vec!["element_change", "bead_reference"],
        unsupported_authority_claims: vec![
            "goal_fulfillment",
            "bead_state",
            "work_execution",
            "authorization",
        ],
    }
}

fn role_projection(role: WorkflowRole) -> RoleProjection {
    let emphasizes = match role {
        WorkflowRole::Planner => vec![
            "accepted_and_proposed_assertions",
            "correspondence",
            "design_space",
        ],
        WorkflowRole::Implementer => vec![
            "normative_assertions",
            "observed_anchors",
            "validation_expectations",
        ],
        WorkflowRole::Reviewer => vec!["proposal_lifecycle", "exact_evidence", "change_anchors"],
        WorkflowRole::Repair => vec![
            "violations",
            "stale_or_indeterminate_evidence",
            "change_anchors",
        ],
    };
    RoleProjection {
        role,
        emphasizes,
        does_not_claim: vec![
            "work_execution",
            "goal_fulfillment",
            "bead_state",
            "authorization",
        ],
    }
}

const fn expert_item_count(items: &[WorkflowItem], operation: WorkflowOperation) -> usize {
    if matches!(
        operation,
        WorkflowOperation::Reconcile
            | WorkflowOperation::ShowLens
            | WorkflowOperation::ExplainViolation
    ) {
        items.len()
    } else {
        0
    }
}

fn invalid(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::InvalidInput, message, false)
}

fn internal(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::Internal, message, false)
}

#[cfg(test)]
mod tests {
    use elements_schema::{
        CorrespondenceCandidate, CorrespondenceCandidateDisposition,
        CorrespondenceSupersessionAnchor, PlannedCorrespondence, PlannedSourceMatch, V6Record,
        compute_v6_content_witness,
    };

    use super::*;

    const GOLDEN: &str = include_str!("../../../testdata/specification-v6/wire-contracts.jsonl");
    const CHANGE: &str = r#"{"schema_version":"elements.change/3.0","record_type":"element_change","change_id":"change:api:v3","revision":1,"action":"modify","reason":"Implement exact relationship assertion","element_ids":["el:api"],"affected_observed_targets":[{"target_kind":"element","observed_element_id":"el:api","before_state_witness":"sha256:1111111111111111111111111111111111111111111111111111111111111111","after_state_witness":"sha256:2222222222222222222222222222222222222222222222222222222222222222"}],"planned_assertion_anchors":[{"assertion_id":"assertion:no-bypass","assertion_revision_id":"assertion-revision:no-bypass:1","assertion_kind":"relationship","assertion_content_witness":"sha256:75d686d0f62c7ea6df27a551a1496973daf231937d5ab38a11d35201f23a0877"}],"correspondence_anchors":[],"reconciliation_anchors":[{"reconciliation_id":"reconciliation:system-local","reconciliation_revision_id":"reconciliation-revision:system-local:1","reconciliation_content_witness":"sha256:252050e49a4d6aa602835dd65b244ce00b5038ef24583ee45fb7288ab180914a"}],"bead_refs":[{"reference_version":"4.0","provider":"beads","record_kind":"issue","native_id":"work:api"}],"provenance":"managed","producer":"agent:codex","recorded_at":"2026-07-27T10:01:00Z","applicability":{"project_id":"project:test","repository":"widgets","commit":"def456"},"outcome":"completed"}"#;
    const AMENDMENT: &str = r#"{"schema_version":"elements.change_amendment/1.0","record_type":"change_amendment","amendment_id":"amendment:api-stale","target_change_id":"change:api:v3","revision":1,"action":{"kind":"staleness"},"reason":"Observation superseded","producer":"human:reviewer","recorded_at":"2026-07-28T01:00:00Z"}"#;

    fn records() -> Vec<V6Record> {
        GOLDEN
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    fn context() -> ApplicabilityContext {
        serde_json::from_value(serde_json::json!({
            "project_id": "project:test",
            "semantic_plane": "semantic",
            "scope_element_ids": ["el:api"]
        }))
        .unwrap()
    }

    fn page() -> WorkflowPageRequest {
        WorkflowPageRequest {
            continuation: None,
            limit: MAX_WORKFLOW_PAGE_SIZE,
            max_bytes: MAX_WORKFLOW_PAGE_BYTES,
            max_tokens: MAX_WORKFLOW_PAGE_TOKENS,
        }
    }

    fn request(operation: WorkflowOperationRequest) -> WorkflowRequest {
        WorkflowRequest {
            schema_version: WORKFLOW_SCHEMA_VERSION.into(),
            role: WorkflowRole::Reviewer,
            detail: WorkflowDetail::Expert,
            page: page(),
            operation,
        }
    }

    fn proposed_assertion() -> PlannedArchitectureAssertion {
        let V6Record::PlannedAssertion(mut proposal) = records().remove(0) else {
            unreachable!()
        };
        proposal.id = V6Identity::new("assertion-revision:proposal:1").unwrap();
        proposal.assertion_id = V6Identity::new("assertion:proposal").unwrap();
        proposal.lifecycle = AssertionLifecycle::Proposed;
        proposal.lifecycle_decision = None;
        proposal.content_witness =
            ContentWitness::new(format!("sha256:{}", "0".repeat(64))).unwrap();
        proposal.content_witness =
            compute_v6_content_witness(&V6Record::PlannedAssertion(proposal.clone())).unwrap();
        proposal
    }

    fn changes() -> Vec<ElementChangeLedgerRecord> {
        vec![
            serde_json::from_str(CHANGE).unwrap(),
            serde_json::from_str(AMENDMENT).unwrap(),
        ]
    }

    fn zero_content_witness() -> ContentWitness {
        ContentWitness::new(format!("sha256:{}", "0".repeat(64))).unwrap()
    }

    fn finalize_assertion(
        mut assertion: PlannedArchitectureAssertion,
    ) -> PlannedArchitectureAssertion {
        assertion.content_witness = zero_content_witness();
        assertion.content_witness =
            compute_v6_content_witness(&V6Record::PlannedAssertion(assertion.clone())).unwrap();
        assertion
    }

    fn finalize_observed(mut observed: ObservedElementRecord) -> ObservedElementRecord {
        observed.content_witness = zero_content_witness();
        observed.content_witness =
            compute_v6_content_witness(&V6Record::ObservedElement(observed.clone())).unwrap();
        observed
    }

    fn finalize_observed_relationship(
        mut relationship: ObservedRelationshipRecord,
    ) -> ObservedRelationshipRecord {
        relationship.content_witness = zero_content_witness();
        relationship.content_witness =
            compute_v6_content_witness(&V6Record::ObservedRelationship(relationship.clone()))
                .unwrap();
        relationship
    }

    fn finalize_correspondence(
        mut correspondence: CorrespondenceRevision,
    ) -> CorrespondenceRevision {
        correspondence.content_witness = zero_content_witness();
        correspondence.content_witness =
            compute_v6_content_witness(&V6Record::Correspondence(correspondence.clone())).unwrap();
        correspondence
    }

    #[allow(clippy::too_many_lines)]
    fn rooted_shape_records(intermediate_kinds: &[&str]) -> Vec<V6Record> {
        let fixture = records();
        let mut root = fixture
            .iter()
            .find_map(|record| match record {
                V6Record::PlannedAssertion(value)
                    if value.assertion_id.as_str() == "plan:system" =>
                {
                    Some(value.clone())
                }
                _ => None,
            })
            .unwrap();
        root.applicability = serde_json::from_value(serde_json::json!({
            "project_id": "project:test"
        }))
        .unwrap();
        root = finalize_assertion(root);

        let mut child = root.clone();
        child.id = V6Identity::new("assertion-revision:child:1").unwrap();
        child.assertion_id = V6Identity::new("plan:child").unwrap();
        child.rationale = "Rooted child".into();
        child.target = serde_json::from_value(serde_json::json!({
            "kind": "node",
            "name": "Child",
            "element_kind": "semantic/component",
            "direct_realization": "required"
        }))
        .unwrap();
        child = finalize_assertion(child);

        let mut placement = fixture
            .iter()
            .find_map(|record| match record {
                V6Record::PlannedAssertion(value)
                    if matches!(value.target, PlannedAssertionTarget::Placement { .. }) =>
                {
                    Some(value.clone())
                }
                _ => None,
            })
            .unwrap();
        placement.id = V6Identity::new("assertion-revision:child-placement:1").unwrap();
        placement.assertion_id = V6Identity::new("assertion:child-placement").unwrap();
        placement.applicability = root.applicability.clone();
        placement.target = serde_json::from_value(serde_json::json!({
            "kind": "placement",
            "ancestor": {"planned_element_id": "plan:system"},
            "descendant": {"planned_element_id": "plan:child"},
            "match": "direct",
            "composition_type_ids": ["elements.core/semantic_member_of"]
        }))
        .unwrap();
        placement = finalize_assertion(placement);

        let observed_template = fixture
            .iter()
            .find_map(|record| match record {
                V6Record::ObservedElement(value) => Some(value.clone()),
                _ => None,
            })
            .unwrap();
        let mut observed_root = observed_template.clone();
        observed_root.id = V6Identity::new("observed:codebase").unwrap();
        observed_root.revision_id = V6Identity::new("observed-revision:codebase:1").unwrap();
        observed_root.element_kind = V6Identity::new("codebase").unwrap();
        observed_root.applicability = root.applicability.clone();
        observed_root = finalize_observed(observed_root);

        let mut observed_nodes = Vec::new();
        for (index, kind) in intermediate_kinds.iter().enumerate() {
            let mut node = observed_template.clone();
            node.id = V6Identity::new(format!("observed:level-{index}")).unwrap();
            node.revision_id =
                V6Identity::new(format!("observed-revision:level-{index}:1")).unwrap();
            node.element_kind = V6Identity::new(*kind).unwrap();
            node.applicability = root.applicability.clone();
            observed_nodes.push(finalize_observed(node));
        }
        let mut observed_child = observed_template;
        observed_child.id = V6Identity::new("observed:child").unwrap();
        observed_child.revision_id = V6Identity::new("observed-revision:child:1").unwrap();
        observed_child.element_kind = V6Identity::new("file").unwrap();
        observed_child.applicability = root.applicability.clone();
        observed_child = finalize_observed(observed_child);

        let relationship_template = fixture
            .iter()
            .find_map(|record| match record {
                V6Record::ObservedRelationship(value) => Some(value.clone()),
                _ => None,
            })
            .unwrap();
        let mut chain = vec![observed_root.id.clone()];
        chain.extend(observed_nodes.iter().map(|node| node.id.clone()));
        chain.push(observed_child.id.clone());
        let mut relationships = Vec::new();
        for (index, endpoints) in chain.windows(2).enumerate() {
            let mut relationship = relationship_template.clone();
            relationship.id = V6Identity::new(format!("source-contains:{index}")).unwrap();
            relationship.revision_id =
                V6Identity::new(format!("source-contains-revision:{index}:1")).unwrap();
            relationship.source_element_id = endpoints[0].clone();
            relationship.target_element_id = endpoints[1].clone();
            relationship.relationship_type_id =
                elements_schema::RelationshipTypeId::new("elements.core/source_contains").unwrap();
            relationship.applicability = root.applicability.clone();
            relationships.push(finalize_observed_relationship(relationship));
        }

        let mut correspondence = fixture
            .iter()
            .find_map(|record| match record {
                V6Record::Correspondence(value) => Some(value.clone()),
                _ => None,
            })
            .unwrap();
        correspondence.correspondence_id = V6Identity::new("correspondence:child").unwrap();
        correspondence.revision_id = V6Identity::new("correspondence-revision:child:1").unwrap();
        correspondence.planned_assertion_id = child.assertion_id.clone();
        correspondence.planned_assertion_revision_id = child.id.clone();
        correspondence.planned_assertion_witness = child.content_witness.clone();
        correspondence.selected_primary_element_id = Some(observed_child.id.clone());
        correspondence.candidates[0].observed_element_id = observed_child.id.clone();
        correspondence.candidates[0].observed_state_witness =
            observed_child.content_witness.clone();
        correspondence.applicability = root.applicability.clone();
        correspondence = finalize_correspondence(correspondence);

        let mut values = vec![
            V6Record::PlannedAssertion(root),
            V6Record::PlannedAssertion(child),
            V6Record::PlannedAssertion(placement),
            V6Record::ObservedElement(observed_root),
        ];
        values.extend(observed_nodes.into_iter().map(V6Record::ObservedElement));
        values.push(V6Record::ObservedElement(observed_child));
        values.extend(
            relationships
                .into_iter()
                .map(V6Record::ObservedRelationship),
        );
        values.push(V6Record::Correspondence(correspondence));
        values
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn unified_reconcile_projects_retained_v7_resolution_ephemerally() {
        let mut records = records();
        let mut observed: ObservedElementRecord = serde_json::from_value(serde_json::json!({
            "schema_version": "elements.graph/2.0",
            "record_type": "observed_element",
            "id": "el:unified",
            "revision_id": "observed:unified:1",
            "element_kind": "file",
            "name": "service.py",
            "semantic_locator": {
                "kind": "file",
                "language": "python",
                "repo_relative_path": "src/service.py"
            },
            "source_fragments": [],
            "content_witness": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
            "snapshot": {
                "snapshot_id": "snapshot:test",
                "content_witness": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
                "observed_at": "2026-07-27T12:05:00Z",
                "provider_id": "elements",
                "input_witnesses": ["sha256:2222222222222222222222222222222222222222222222222222222222222222"]
            },
            "applicability": {"project_id": "project:test", "semantic_plane": "semantic"},
            "provenance": {"kind": "observed", "actor": "analyzer:python"},
            "recorded_at": "2026-07-27T12:05:00Z"
        }))
        .unwrap();
        observed.content_witness =
            compute_v6_content_witness(&V6Record::ObservedElement(observed.clone())).unwrap();
        records.push(V6Record::ObservedElement(observed.clone()));
        let locator = observed.semantic_locator.clone().unwrap();
        let planned = PlannedCorrespondence {
            schema_version: elements_schema::PLANNED_CORRESPONDENCE_SCHEMA_VERSION.into(),
            record_type: "planned_correspondence".into(),
            planned_correspondence_id: V6Identity::new("planned-correspondence:unified").unwrap(),
            planned_assertion_id: V6Identity::new("plan:unified").unwrap(),
            lifecycle: None,
            planned_assertion_revision_id: None,
            planned_assertion_witness: None,
            applicability: serde_json::from_value(serde_json::json!({
                "project_id": "project:test"
            }))
            .unwrap(),
            match_expectation: PlannedSourceMatch {
                element_kind: observed.element_kind,
                repo_relative_path: V6Identity::new(locator.repo_relative_path).unwrap(),
                language: Some(V6Identity::new(locator.language).unwrap()),
            },
            selection: None,
            transition: None,
            advisory: Some("guide only".into()),
        };
        let revision = PlannedCorrespondenceRevision {
            record_type: "planned_correspondence_revision".into(),
            schema_version: elements_schema::PLANNED_CORRESPONDENCE_SCHEMA_VERSION.into(),
            planned_correspondence_id: planned.planned_correspondence_id.clone(),
            revision_id: V6Identity::new("planned-correspondence-revision:unified:1").unwrap(),
            revision: 1,
            content_witness: elements_schema::compute_planned_correspondence_witness(&planned)
                .unwrap(),
            previous_revision_id: None,
            previous_content_witness: None,
            record: planned,
        };
        let snapshot = records
            .iter()
            .find_map(|record| match record {
                V6Record::ObservedElement(value) => Some(value.snapshot.clone()),
                _ => None,
            })
            .unwrap();
        let response = execute_unified_dataset(
            UnifiedWorkflowDataset {
                v6: WorkflowDataset::records_only(&records),
                planned_correspondences: std::slice::from_ref(&revision),
            },
            &request(WorkflowOperationRequest::Reconcile {
                applicability: serde_json::from_value(serde_json::json!({
                    "project_id": "project:test",
                    "semantic_plane": "semantic"
                }))
                .unwrap(),
                snapshot,
                producer_version: V6Identity::new("elements.test/reconcile").unwrap(),
                evaluated_at: V6Identity::new("2026-08-10T00:00:00Z").unwrap(),
            }),
        )
        .unwrap();
        let row = response.items.iter().find_map(|item| match item {
            WorkflowItem::PlannedCorrespondenceResolution(value) => Some(value),
            _ => None,
        });
        assert!(row.is_some());
        assert!(row.unwrap().conflicts.is_empty());
        let context = response.reconciliation_context.as_ref().unwrap();
        let batch = resolve_planned_correspondence_batch(
            &records,
            std::slice::from_ref(&revision),
            &context.applicability,
            &context.snapshot,
            32,
            None,
        )
        .unwrap();
        assert_eq!(batch.total, 1);
        assert_eq!(batch.returned, 1);
        assert_eq!(batch.counts.satisfied, 1);
        assert!(response
            .items
            .iter()
            .all(|item| !matches!(item, WorkflowItem::Reconciliation(value) if value.record_type == "resolved_correspondence")));
    }

    fn finalize_reconciliation(mut reconciliation: ReconciliationRecord) -> ReconciliationRecord {
        reconciliation.content_witness = zero_content_witness();
        reconciliation.content_witness =
            compute_v6_content_witness(&V6Record::Reconciliation(reconciliation.clone())).unwrap();
        reconciliation
    }

    fn architecture_matrix_records() -> Vec<V6Record> {
        let mut values = records();
        let prohibited = values
            .iter()
            .find_map(|record| match record {
                V6Record::PlannedAssertion(value)
                    if value.assertion_id.as_str() == "assertion:no-bypass" =>
                {
                    Some(value.clone())
                }
                _ => None,
            })
            .unwrap();
        let mut required = prohibited.clone();
        required.id = V6Identity::new("assertion-revision:required-storage:1").unwrap();
        required.assertion_id = V6Identity::new("assertion:required-storage").unwrap();
        required.rationale = "API requires storage".into();
        let PlannedAssertionTarget::Relationship { strength, .. } = &mut required.target else {
            unreachable!()
        };
        *strength = AssertionStrength::Required;
        required = finalize_assertion(required);

        let mut proposed = proposed_assertion();
        proposed.rationale = "Proposed cache constituent".into();
        proposed = finalize_assertion(proposed);

        let mut orphan = values
            .iter()
            .find_map(|record| match record {
                V6Record::ObservedElement(value) => Some(value.clone()),
                _ => None,
            })
            .unwrap();
        orphan.id = V6Identity::new("el:unplanned").unwrap();
        orphan.revision_id = V6Identity::new("observed-element:unplanned:1").unwrap();
        orphan.name = Some("Unplanned worker".into());
        orphan.applicability.scope_element_ids = vec![orphan.id.clone()];
        orphan = finalize_observed(orphan);

        let system_local = values
            .iter()
            .find_map(|record| match record {
                V6Record::Reconciliation(value) => Some(value.clone()),
                _ => None,
            })
            .unwrap();
        let mut system_aggregate = system_local.clone();
        system_aggregate.reconciliation_id =
            V6Identity::new("reconciliation:system-aggregate").unwrap();
        system_aggregate.revision_id =
            V6Identity::new("reconciliation-revision:system-aggregate:1").unwrap();
        system_aggregate.aspect = ReconciliationAspect::Aggregate;
        system_aggregate.state = ReconciliationState::Indeterminate;
        system_aggregate.subcode =
            V6Identity::new("elements.reconciliation/aggregate_indeterminate").unwrap();
        system_aggregate.message = "Aggregate evidence is incomplete".into();
        system_aggregate = finalize_reconciliation(system_aggregate);

        let coverage_revision_id = values
            .iter()
            .find_map(|record| match record {
                V6Record::ObservationCoverage(value) => Some(value.revision_id.clone()),
                _ => None,
            })
            .unwrap();
        let mut prohibited_absence = system_local.clone();
        prohibited_absence.reconciliation_id =
            V6Identity::new("reconciliation:no-bypass-local").unwrap();
        prohibited_absence.revision_id =
            V6Identity::new("reconciliation-revision:no-bypass-local:1").unwrap();
        prohibited_absence.planned_assertion_revision_id = prohibited.id.clone();
        prohibited_absence.state = ReconciliationState::Satisfied;
        prohibited_absence.subcode =
            V6Identity::new("elements.reconciliation/prohibited_absent").unwrap();
        prohibited_absence
            .endpoint_correspondence_revision_ids
            .clear();
        prohibited_absence.observed_record_revision_ids.clear();
        prohibited_absence.coverage_revision_ids = vec![coverage_revision_id.clone()];
        prohibited_absence.applicability = prohibited.applicability.clone();
        prohibited_absence.message = "Complete coverage confirms absence".into();
        prohibited_absence = finalize_reconciliation(prohibited_absence);

        let mut required_missing = prohibited_absence.clone();
        required_missing.reconciliation_id =
            V6Identity::new("reconciliation:required-storage-local").unwrap();
        required_missing.revision_id =
            V6Identity::new("reconciliation-revision:required-storage-local:1").unwrap();
        required_missing.planned_assertion_revision_id = required.id.clone();
        required_missing.state = ReconciliationState::Missing;
        required_missing.subcode =
            V6Identity::new("elements.reconciliation/required_missing").unwrap();
        required_missing.message = "Complete coverage confirms the required edge is missing".into();
        required_missing = finalize_reconciliation(required_missing);

        values.extend([
            V6Record::PlannedAssertion(required),
            V6Record::PlannedAssertion(proposed),
            V6Record::ObservedElement(orphan),
            V6Record::Reconciliation(system_aggregate),
            V6Record::Reconciliation(prohibited_absence),
            V6Record::Reconciliation(required_missing),
        ]);
        values
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn accepted_semantic_members_project_as_planned_hierarchy() {
        let fixture = records();
        let node_template = fixture
            .iter()
            .find_map(|record| match record {
                V6Record::PlannedAssertion(value)
                    if value.assertion_id.as_str() == "plan:system" =>
                {
                    Some(value.clone())
                }
                _ => None,
            })
            .unwrap();
        let relationship_template = fixture
            .iter()
            .find_map(|record| match record {
                V6Record::PlannedAssertion(value)
                    if value.assertion_id.as_str() == "assertion:no-bypass" =>
                {
                    Some(value.clone())
                }
                _ => None,
            })
            .unwrap();
        let mut values = vec![V6Record::PlannedAssertion(node_template.clone())];
        for index in 1..=3 {
            let child_id = format!("plan:application-child-{index}");
            let mut child = node_template.clone();
            child.assertion_id = V6Identity::new(&child_id).unwrap();
            child.id =
                V6Identity::new(format!("assertion-revision:application-child-{index}:1")).unwrap();
            child.rationale = format!("Application child {index}");
            child = finalize_assertion(child);

            let mut membership = relationship_template.clone();
            membership.assertion_id =
                V6Identity::new(format!("assertion:application-child-{index}-member")).unwrap();
            membership.id = V6Identity::new(format!(
                "assertion-revision:application-child-{index}-member:1"
            ))
            .unwrap();
            membership.rationale = format!("Application child {index} is a semantic member");
            let PlannedAssertionTarget::Relationship {
                source,
                target,
                relationship_type_id,
                strength,
                match_semantics,
                ..
            } = &mut membership.target
            else {
                unreachable!()
            };
            *source = serde_json::from_value(serde_json::json!({"planned_element_id": child_id}))
                .unwrap();
            *target =
                serde_json::from_value(serde_json::json!({"planned_element_id": "plan:system"}))
                    .unwrap();
            *relationship_type_id = Some(
                elements_schema::RelationshipTypeId::new("elements.core/semantic_member_of")
                    .unwrap(),
            );
            *strength = AssertionStrength::Required;
            *match_semantics = RelationshipMatch::Direct;
            membership = finalize_assertion(membership);
            values.extend([
                V6Record::PlannedAssertion(child),
                V6Record::PlannedAssertion(membership),
            ]);
        }

        let mut cardinality = relationship_template.clone();
        cardinality.assertion_id = V6Identity::new("assertion:system-members-exhaustive").unwrap();
        cardinality.id = V6Identity::new("assertion-revision:system-members-exhaustive:1").unwrap();
        cardinality.rationale = "System membership is exhaustive".into();
        cardinality.target = serde_json::from_value(serde_json::json!({
            "kind": "cardinality",
            "subject": {"planned_element_id": "plan:system"},
            "relationship_type_id": "elements.core/semantic_member_of",
            "direction": "incoming",
            "minimum": 3,
            "maximum": 3,
            "membership": "exhaustive"
        }))
        .unwrap();
        values.push(V6Record::PlannedAssertion(finalize_assertion(cardinality)));

        let evaluator =
            V6ArchitectureEvaluator::new(WorkflowDataset::records_only(&values)).unwrap();
        let rows = evaluator
            .node(&[], Some(&context()))
            .into_iter()
            .filter_map(|item| match item {
                WorkflowItem::ArchitectureProjection(row) => Some(row),
                _ => None,
            })
            .collect::<Vec<_>>();
        for index in 1..=3 {
            let id = format!("plan:application-child-{index}");
            let child = rows
                .iter()
                .find(|row| {
                    row.assertion
                        .as_ref()
                        .is_some_and(|assertion| assertion.assertion_id == id)
                })
                .unwrap();
            assert_eq!(child.parent_id.as_deref(), Some("plan:system"));

            let owned_constraints = rows
                .iter()
                .filter(|row| {
                    row.parent_id.as_deref() == Some(id.as_str())
                        && row.presentation_kind == ArchitecturePresentationKind::PlannedConstraint
                })
                .collect::<Vec<_>>();
            assert_eq!(owned_constraints.len(), 1);
            assert_eq!(
                owned_constraints[0]
                    .assertion
                    .as_ref()
                    .unwrap()
                    .assertion_id,
                format!("assertion:application-child-{index}-member")
            );
        }
        let parent_constraints = rows
            .iter()
            .filter(|row| {
                row.parent_id.as_deref() == Some("plan:system")
                    && row.presentation_kind == ArchitecturePresentationKind::PlannedConstraint
            })
            .collect::<Vec<_>>();
        assert_eq!(parent_constraints.len(), 1);
        assert_eq!(
            parent_constraints[0]
                .assertion
                .as_ref()
                .unwrap()
                .assertion_id,
            "assertion:system-members-exhaustive"
        );
        assert!(
            rows.iter()
                .filter(|row| {
                    row.presentation_kind == ArchitecturePresentationKind::PlannedConstraint
                        && row.lifecycle == Some(AssertionLifecycle::Accepted)
                })
                .all(|row| row.parent_id.is_some())
        );
    }

    #[test]
    fn every_constraint_target_has_explicit_presentation_ownership() {
        let template = records()
            .into_iter()
            .find_map(|record| match record {
                V6Record::PlannedAssertion(value)
                    if matches!(value.target, PlannedAssertionTarget::Relationship { .. }) =>
                {
                    Some(value)
                }
                _ => None,
            })
            .unwrap();
        let parents = BTreeMap::new();
        let cases = [
            (
                serde_json::json!({
                    "kind": "relationship",
                    "source": {"planned_element_id": "plan:source"},
                    "target": {"planned_element_id": "plan:target"},
                    "relationship_type_id": "elements.core/semantic_member_of",
                    "strength": "required",
                    "match": {"kind": "direct"}
                }),
                "plan:source",
            ),
            (
                serde_json::json!({
                    "kind": "placement",
                    "ancestor": {"planned_element_id": "plan:ancestor"},
                    "descendant": {"planned_element_id": "plan:descendant"},
                    "match": "direct"
                }),
                "plan:descendant",
            ),
            (
                serde_json::json!({
                    "kind": "cardinality",
                    "subject": {"planned_element_id": "plan:subject"},
                    "relationship_type_id": "elements.core/semantic_member_of",
                    "direction": "outgoing",
                    "minimum": 0,
                    "maximum": "unbounded",
                    "membership": "open"
                }),
                "plan:subject",
            ),
        ];
        for (target, expected_owner) in cases {
            let mut assertion = template.clone();
            assertion.target = serde_json::from_value(target).unwrap();
            assert_eq!(
                assertion_presentation_parent(&assertion, &parents).as_deref(),
                Some(expected_owner)
            );
        }
    }

    #[test]
    fn proposed_semantic_membership_establishes_presentation_parentage() {
        let source_records = records();
        let mut child = source_records
            .iter()
            .find_map(|record| match record {
                V6Record::PlannedAssertion(value)
                    if matches!(value.target, PlannedAssertionTarget::Node { .. }) =>
                {
                    Some(value.clone())
                }
                _ => None,
            })
            .unwrap();
        child.assertion_id = V6Identity::new("plan:proposed-child").unwrap();
        child.id = V6Identity::new("assertion-revision:proposed-child:1").unwrap();
        child.rationale = "Proposed child constituent".into();
        child = finalize_assertion(child);

        let mut membership = source_records
            .iter()
            .find_map(|record| match record {
                V6Record::PlannedAssertion(value)
                    if matches!(value.target, PlannedAssertionTarget::Relationship { .. }) =>
                {
                    Some(value.clone())
                }
                _ => None,
            })
            .unwrap();
        membership.assertion_id = V6Identity::new("assertion:proposed-child-member").unwrap();
        membership.id = V6Identity::new("assertion-revision:proposed-child-member:1").unwrap();
        membership.lifecycle = AssertionLifecycle::Proposed;
        membership.lifecycle_decision = None;
        membership.rationale = "Proposed child is a semantic member".into();
        let PlannedAssertionTarget::Relationship {
            source,
            target,
            relationship_type_id,
            strength,
            match_semantics,
            ..
        } = &mut membership.target
        else {
            unreachable!()
        };
        *source = serde_json::from_value(
            serde_json::json!({"planned_element_id": "plan:proposed-child"}),
        )
        .unwrap();
        *target = serde_json::from_value(serde_json::json!({"planned_element_id": "plan:system"}))
            .unwrap();
        *relationship_type_id = Some(
            elements_schema::RelationshipTypeId::new("elements.core/semantic_member_of").unwrap(),
        );
        *strength = AssertionStrength::Required;
        *match_semantics = RelationshipMatch::Direct;
        membership = finalize_assertion(membership);

        let mut values = source_records;
        values.extend([
            V6Record::PlannedAssertion(child),
            V6Record::PlannedAssertion(membership),
        ]);
        let evaluator =
            V6ArchitectureEvaluator::new(WorkflowDataset::records_only(&values)).unwrap();
        let rows = evaluator
            .node(&[], Some(&context()))
            .into_iter()
            .filter_map(|item| match item {
                WorkflowItem::ArchitectureProjection(row) => Some(row),
                _ => None,
            })
            .collect::<Vec<_>>();

        let child = rows
            .iter()
            .find(|row| {
                row.assertion
                    .as_ref()
                    .is_some_and(|value| value.assertion_id == "plan:proposed-child")
            })
            .unwrap();
        assert_eq!(child.parent_id.as_deref(), Some("plan:system"));

        let membership = rows
            .iter()
            .find(|row| {
                row.assertion
                    .as_ref()
                    .is_some_and(|value| value.assertion_id == "assertion:proposed-child-member")
            })
            .unwrap();
        assert_eq!(membership.lifecycle, Some(AssertionLifecycle::Proposed));
        assert!(!membership.normative);
        assert_eq!(membership.parent_id.as_deref(), Some("plan:proposed-child"));
    }

    fn all_workflow_requests() -> Vec<WorkflowRequest> {
        let records = records();
        let proposal = proposed_assertion();
        let proposal_digest = format!(
            "sha256:{:x}",
            Sha256::digest(serde_json::to_vec(&proposal).unwrap())
        );
        let snapshot = records
            .iter()
            .find_map(|record| match record {
                V6Record::ObservedElement(value) => Some(value.snapshot.clone()),
                _ => None,
            })
            .unwrap();
        vec![
            request(WorkflowOperationRequest::ProposeArchitecture {
                proposal: proposal.clone(),
            }),
            request(WorkflowOperationRequest::ReviewArchitectureProposal {
                assertion_id: proposal.assertion_id.to_string(),
                expected_preview_digest: proposal_digest.clone(),
                review: ReviewPreviewRequest {
                    decision: ReviewDecision::Accept,
                    revision_id: V6Identity::new("assertion-revision:proposal:2").unwrap(),
                    recorded_at: V6Identity::new("2026-07-28T02:00:00Z").unwrap(),
                    provenance: V6Provenance {
                        kind: elements_schema::V6ProvenanceKind::Declared,
                        actor: V6Identity::new("user:reviewer").unwrap(),
                        authority_witness: Some(
                            ContentWitness::new(proposal_digest.clone()).unwrap(),
                        ),
                    },
                    actor: V6Identity::new("user:reviewer").unwrap(),
                    authority_witness: ContentWitness::new(proposal_digest).unwrap(),
                    rationale: V6Identity::new("reviewed exact proposal").unwrap(),
                },
            }),
            request(WorkflowOperationRequest::Reconcile {
                applicability: context(),
                snapshot,
                producer_version: V6Identity::new("elements.reconciliation/2.0").unwrap(),
                evaluated_at: V6Identity::new("2026-07-28T02:00:00Z").unwrap(),
            }),
            request(WorkflowOperationRequest::ExplainViolation {
                reconciliation_revision_id: "reconciliation-revision:system-local:1".into(),
            }),
            request(WorkflowOperationRequest::ShowLens {
                lens_id: "elements.lens/dependency".into(),
            }),
        ]
    }

    #[test]
    fn all_workflow_requests_round_trip_and_reject_unknown_fields() {
        for workflow in all_workflow_requests() {
            let value = serde_json::to_value(&workflow).unwrap();
            let decoded: WorkflowRequest =
                serde_json::from_value(value.clone()).unwrap_or_else(|error| {
                    panic!(
                        "{:?} did not deserialize: {error}",
                        workflow.operation.operation()
                    )
                });
            assert_eq!(decoded, workflow);

            let mut unknown = value;
            unknown
                .as_object_mut()
                .unwrap()
                .insert("unknown_operation_field".into(), serde_json::json!(true));
            assert!(
                serde_json::from_value::<WorkflowRequest>(unknown).is_err(),
                "{:?} accepted an unknown flattened operation field",
                workflow.operation.operation()
            );
        }
    }

    #[test]
    fn advertises_and_executes_all_five_versioned_operations() {
        let records = records();
        let advertised = capabilities();
        assert_eq!(advertised.capabilities.len(), 5);
        assert!(advertised.capabilities.iter().all(|item| item.read_only));
        let advertised_operations = advertised
            .capabilities
            .iter()
            .map(|capability| capability.operation.as_str())
            .collect::<BTreeSet<_>>();
        assert!(
            ["orient", "get_change_contract", "check_proposed_change"]
                .into_iter()
                .all(|retired| !advertised_operations.contains(retired))
        );

        let proposal = proposed_assertion();
        let proposal_digest = format!(
            "sha256:{:x}",
            Sha256::digest(serde_json::to_vec(&proposal).unwrap())
        );
        let snapshot = records
            .iter()
            .find_map(|record| match record {
                V6Record::ObservedElement(value) => Some(value.snapshot.clone()),
                _ => None,
            })
            .unwrap();
        let operations = vec![
            request(WorkflowOperationRequest::ProposeArchitecture {
                proposal: proposal.clone(),
            }),
            request(WorkflowOperationRequest::ReviewArchitectureProposal {
                assertion_id: proposal.assertion_id.to_string(),
                expected_preview_digest: proposal_digest.clone(),
                review: ReviewPreviewRequest {
                    decision: ReviewDecision::Accept,
                    revision_id: V6Identity::new("assertion-revision:proposal:2").unwrap(),
                    recorded_at: V6Identity::new("2026-07-28T02:00:00Z").unwrap(),
                    provenance: V6Provenance {
                        kind: elements_schema::V6ProvenanceKind::Declared,
                        actor: V6Identity::new("user:reviewer").unwrap(),
                        authority_witness: Some(ContentWitness::new(&proposal_digest).unwrap()),
                    },
                    actor: V6Identity::new("user:reviewer").unwrap(),
                    authority_witness: ContentWitness::new(&proposal_digest).unwrap(),
                    rationale: V6Identity::new("reviewed exact proposal").unwrap(),
                },
            }),
            request(WorkflowOperationRequest::Reconcile {
                applicability: context(),
                snapshot,
                producer_version: V6Identity::new("elements.reconciliation/2.0").unwrap(),
                evaluated_at: V6Identity::new("2026-07-28T02:00:00Z").unwrap(),
            }),
            request(WorkflowOperationRequest::ExplainViolation {
                reconciliation_revision_id: "reconciliation-revision:system-local:1".into(),
            }),
            request(WorkflowOperationRequest::ShowLens {
                lens_id: "elements.lens/dependency".into(),
            }),
        ];
        for workflow in operations {
            let input_records = if matches!(
                workflow.operation,
                WorkflowOperationRequest::ReviewArchitectureProposal { .. }
            ) {
                vec![V6Record::PlannedAssertion(proposal.clone())]
            } else {
                records.clone()
            };
            let response = execute(&input_records, &workflow).unwrap_or_else(|error| {
                panic!(
                    "{:?} failed: {}",
                    workflow.operation.operation(),
                    error.message
                )
            });
            assert_eq!(response.schema_version, WORKFLOW_SCHEMA_VERSION);
            assert_eq!(response.operation, workflow.operation.operation());
            assert!(
                response
                    .authority
                    .unsupported_authority_claims
                    .contains(&"goal_fulfillment")
            );
        }
    }

    #[test]
    fn one_v6_evaluator_drives_plan_node_reconcile_and_explain() {
        let records = records();
        let changes = changes();
        let dataset = WorkflowDataset {
            v6_records: &records,
            change_records: &changes,
        };
        let evaluator = V6ArchitectureEvaluator::new(dataset).unwrap();
        assert_eq!(
            V6_ARCHITECTURE_EVALUATOR_VERSION,
            "elements.v6_architecture_evaluator/1.0"
        );
        assert_eq!(
            evaluator.source_content_witness(),
            source_witness(&records, &changes).unwrap()
        );

        let plans = evaluator.plan(&[], Some(&context()));
        let living_ids = plans
            .iter()
            .filter_map(|item| match item {
                WorkflowItem::PlannedAssertion(assertion) => {
                    Some(assertion.assertion_id.to_string())
                }
                _ => None,
            })
            .collect::<BTreeSet<_>>();
        assert_eq!(living_ids.len(), plans.len());
        assert!(plans.iter().all(|item| matches!(
            item,
            WorkflowItem::PlannedAssertion(assertion)
                if assertion.schema_version == elements_schema::V6_PLANNED_ASSERTION_SCHEMA_VERSION
        )));

        let nodes = evaluator.node(&[], Some(&context()));
        assert!(!nodes.is_empty());
        assert!(
            nodes
                .iter()
                .all(|item| matches!(item, WorkflowItem::ArchitectureProjection(_)))
        );

        let snapshot = records
            .iter()
            .find_map(|record| match record {
                V6Record::ObservedElement(value) => Some(value.snapshot.clone()),
                _ => None,
            })
            .unwrap();
        let producer_version = V6Identity::new("elements.reconciliation/2.0").unwrap();
        let evaluated_at = V6Identity::new("2026-07-28T02:00:00Z").unwrap();
        let reconciliation = evaluator
            .reconcile(&context(), &snapshot, &producer_version, &evaluated_at)
            .unwrap();
        let reconciliation_response = execute_dataset(
            dataset,
            &request(WorkflowOperationRequest::Reconcile {
                applicability: context(),
                snapshot,
                producer_version,
                evaluated_at,
            }),
        )
        .unwrap();
        assert_eq!(reconciliation, reconciliation_response.items);

        let explanation = evaluator
            .explain(
                "reconciliation-revision:system-local:1",
                WorkflowDetail::Expert,
            )
            .unwrap();
        let explanation_response = execute_dataset(
            dataset,
            &request(WorkflowOperationRequest::ExplainViolation {
                reconciliation_revision_id: "reconciliation-revision:system-local:1".into(),
            }),
        )
        .unwrap();
        assert_eq!(explanation, explanation_response.items);
    }

    #[test]
    fn review_requires_the_exact_proposal_digest_as_authority_witness() {
        let proposal = proposed_assertion();
        let proposal_record = V6Record::PlannedAssertion(proposal.clone());
        let digest = format!(
            "sha256:{:x}",
            Sha256::digest(serde_json::to_vec(&proposal).unwrap())
        );
        let mut review = request(WorkflowOperationRequest::ReviewArchitectureProposal {
            assertion_id: proposal.assertion_id.to_string(),
            expected_preview_digest: digest,
            review: ReviewPreviewRequest {
                decision: ReviewDecision::Accept,
                revision_id: V6Identity::new("assertion-revision:proposal:2").unwrap(),
                recorded_at: V6Identity::new("2026-07-28T02:00:00Z").unwrap(),
                provenance: V6Provenance {
                    kind: elements_schema::V6ProvenanceKind::Declared,
                    actor: V6Identity::new("user:reviewer").unwrap(),
                    authority_witness: None,
                },
                actor: V6Identity::new("user:reviewer").unwrap(),
                authority_witness: ContentWitness::new(format!("sha256:{}", "f".repeat(64)))
                    .unwrap(),
                rationale: V6Identity::new("reviewed").unwrap(),
            },
        });
        let error = execute(std::slice::from_ref(&proposal_record), &review).unwrap_err();
        assert_eq!(error.kind, ErrorKind::InvalidInput);
        if let WorkflowOperationRequest::ReviewArchitectureProposal {
            expected_preview_digest,
            ..
        } = &mut review.operation
        {
            *expected_preview_digest = format!("sha256:{}", "e".repeat(64));
        }
        let error = execute(&[proposal_record], &review).unwrap_err();
        assert_eq!(error.kind, ErrorKind::StaleState);
    }

    #[test]
    fn pages_are_hard_bounded_deterministic_and_stale_safe() {
        let records = records();
        let mut workflow = request(WorkflowOperationRequest::ShowLens {
            lens_id: "elements.lens/dependency".into(),
        });
        workflow.role = WorkflowRole::Planner;
        workflow.page.limit = 2;
        workflow.page.max_bytes = 8 * 1024;
        workflow.page.max_tokens = 2 * 1024;
        let first = execute(&records, &workflow).unwrap();
        assert!(serde_json::to_vec(&first).unwrap().len() <= workflow.page.max_bytes);
        assert!(first.page.approximate_tokens <= workflow.page.max_tokens);
        assert!(first.page.has_more);

        workflow.page.continuation = first.page.continuation.clone();
        let second = execute(&records, &workflow).unwrap();
        let first_keys = first
            .items
            .iter()
            .map(item_sort_key)
            .collect::<BTreeSet<_>>();
        let second_keys = second
            .items
            .iter()
            .map(item_sort_key)
            .collect::<BTreeSet<_>>();
        assert!(first_keys.is_disjoint(&second_keys));

        let mut reordered = records.clone();
        reordered.reverse();
        assert_eq!(
            execute(&reordered, &workflow)
                .unwrap()
                .source_content_witness,
            second.source_content_witness
        );
        let mut mutated = records;
        mutated.push(V6Record::PlannedAssertion(proposed_assertion()));
        assert_eq!(
            execute(&mutated, &workflow).unwrap_err().kind,
            ErrorKind::StaleState
        );
    }

    #[test]
    fn concise_reconcile_hoists_context_and_default_pages_are_byte_first() {
        let records = records();
        let snapshot = records
            .iter()
            .find_map(|record| match record {
                V6Record::ObservedElement(value) => Some(value.snapshot.clone()),
                _ => None,
            })
            .expect("fixture snapshot");
        let mut workflow = request(WorkflowOperationRequest::Reconcile {
            applicability: context(),
            snapshot,
            producer_version: V6Identity::new("elements.reconciliation/2.0").unwrap(),
            evaluated_at: V6Identity::new("2026-07-28T02:00:00Z").unwrap(),
        });
        workflow.detail = WorkflowDetail::Concise;

        let response = execute(&records, &workflow).expect("concise reconciliation");
        assert!(response.reconciliation_context.is_some());
        let concise_coverage = response
            .intent_scaffold_coverage
            .clone()
            .expect("ordinary reconcile always returns coverage summary");
        assert_eq!(
            concise_coverage
                .containment_shape
                .as_ref()
                .map(|report| report.schema_version.as_str()),
            Some(elements_schema::INTENT_SCAFFOLD_CONTAINMENT_SHAPE_SCHEMA_VERSION)
        );
        let containment = concise_coverage.containment_shape.as_ref().unwrap();
        assert_eq!(
            containment.root_binding_status,
            elements_schema::IntentScaffoldRootBindingStatus::MissingObservedRoot
        );
        assert_eq!(containment.matched_count, 0);
        assert!(containment.findings.iter().all(|finding| {
            finding
                .intent_id
                .as_ref()
                .is_none_or(|id| id.as_str() != "plan:system")
        }));
        assert!(
            response
                .items
                .iter()
                .all(|item| matches!(item, WorkflowItem::ConciseReconciliationProjection(_)))
        );
        for item in &response.items {
            let encoded = serde_json::to_string(item).unwrap();
            assert!(!encoded.contains("\"producer_version\""));
            assert!(!encoded.contains("\"input_witnesses\""));
            assert!(!encoded.contains("\"freshness_witnesses\""));
            assert!(!encoded.contains("\"analyzer_witnesses\""));
        }
        assert_eq!(response.page.returned, response.page.total);
        assert!(!response.page.has_more);

        workflow.page.limit = 1;
        workflow.page.continuation = None;
        let explicit = execute(&records, &workflow).expect("explicit reconciliation limit");
        assert!(explicit.page.returned <= 1);
        assert_eq!(explicit.intent_scaffold_coverage, Some(concise_coverage));
        for policy in [
            IntentScaffoldCoveragePolicy::Advisory,
            IntentScaffoldCoveragePolicy::Warn,
            IntentScaffoldCoveragePolicy::Strict,
        ] {
            let projection = project_intent_scaffold_coverage_policy(
                policy,
                explicit.intent_scaffold_coverage.clone().unwrap(),
            );
            assert!(projection.command_success);
            assert!(!projection.hard_gate);
        }
        assert_eq!(WorkflowPageRequest::default().limit, MAX_WORKFLOW_PAGE_SIZE);
        assert_eq!(
            WorkflowPageRequest::default().max_bytes,
            MAX_WORKFLOW_PAGE_BYTES
        );
        assert_eq!(
            WorkflowPageRequest::default().max_tokens,
            MAX_WORKFLOW_PAGE_TOKENS
        );
    }

    #[test]
    fn containment_shape_paths_use_relative_context_and_degrade_conservatively() {
        let direct = BTreeMap::from([("child".into(), BTreeSet::from(["root".into()]))]);
        let empty = BTreeSet::new();
        assert_eq!(
            containment_path("child", "root", &direct, &empty, &mut BTreeSet::new()),
            ContainmentPath::Found(vec!["root".into(), "child".into()])
        );

        let skipped = BTreeMap::from([
            ("package".into(), BTreeSet::from(["root".into()])),
            ("child".into(), BTreeSet::from(["package".into()])),
        ]);
        assert_eq!(
            containment_path("child", "root", &skipped, &empty, &mut BTreeSet::new()),
            ContainmentPath::Found(vec!["root".into(), "package".into(), "child".into()])
        );
        assert_eq!(
            containment_path("unmatched", "root", &direct, &empty, &mut BTreeSet::new()),
            ContainmentPath::Missing
        );

        let ambiguous = BTreeMap::from([(
            "child".into(),
            BTreeSet::from(["left".into(), "right".into()]),
        )]);
        assert_eq!(
            containment_path("child", "root", &ambiguous, &empty, &mut BTreeSet::new()),
            ContainmentPath::Indeterminate
        );
        assert_eq!(
            containment_path(
                "child",
                "root",
                &direct,
                &BTreeSet::from(["child".into()]),
                &mut BTreeSet::new(),
            ),
            ContainmentPath::Indeterminate
        );

        let mut placement = records()
            .into_iter()
            .find_map(|record| match record {
                V6Record::PlannedAssertion(value)
                    if matches!(
                        value.target,
                        PlannedAssertionTarget::Placement {
                            match_semantics: PlacementMatch::DescendantPath,
                            ..
                        }
                    ) =>
                {
                    Some(value)
                }
                _ => None,
            })
            .expect("descendant-path fixture");
        let (exact, flexible) = intent_containment_parents(&[&placement], &context());
        assert!(!exact.contains_key("plan:function"));
        assert_eq!(
            flexible.get("plan:function"),
            Some(&BTreeSet::from(["plan:system".into()]))
        );
        assert_eq!(
            containment_path(
                "el:function",
                "el:system",
                &BTreeMap::from([
                    ("el:package".into(), BTreeSet::from(["el:system".into()])),
                    ("el:function".into(), BTreeSet::from(["el:package".into()]),),
                ]),
                &BTreeSet::new(),
                &mut BTreeSet::new(),
            ),
            ContainmentPath::Found(vec![
                "el:system".into(),
                "el:package".into(),
                "el:function".into(),
            ])
        );

        placement.lifecycle = AssertionLifecycle::Withdrawn;
        let (withdrawn_exact, withdrawn_flexible) =
            intent_containment_parents(&[&placement], &context());
        assert!(withdrawn_exact.is_empty());
        assert!(withdrawn_flexible.is_empty());

        placement.lifecycle = AssertionLifecycle::Accepted;
        let incompatible: ApplicabilityContext = serde_json::from_value(serde_json::json!({
            "project_id": "project:other",
            "semantic_plane": "semantic"
        }))
        .unwrap();
        let (incompatible_exact, incompatible_flexible) =
            intent_containment_parents(&[&placement], &incompatible);
        assert!(incompatible_exact.is_empty());
        assert!(incompatible_flexible.is_empty());
    }

    #[test]
    fn rooted_containment_shape_is_language_stable_and_preserves_raw_paths() {
        let cases: &[(&str, &[&str])] = &[
            ("rust", &["directory", "package"]),
            ("go", &["directory", "package"]),
            ("python", &["directory"]),
            ("mixed-language", &["directory", "package", "directory"]),
            ("future-unknown", &["future/container"]),
        ];
        for (name, intermediate_kinds) in cases {
            let records = rooted_shape_records(intermediate_kinds);
            let snapshot = records
                .iter()
                .find_map(|record| match record {
                    V6Record::ObservedElement(value) => Some(value.snapshot.clone()),
                    _ => None,
                })
                .unwrap();
            let report = intent_scaffold_coverage_report(&records, &context(), &snapshot)
                .containment_shape
                .unwrap();
            assert_eq!(
                report.root_binding_status,
                elements_schema::IntentScaffoldRootBindingStatus::Bound,
                "{name}"
            );
            assert_eq!(
                report.normalization_policy,
                elements_schema::IntentScaffoldDepthNormalizationPolicy::IdentityV1,
                "{name}"
            );
            assert_eq!(report.evaluated_count, 1, "{name}");
            assert_eq!(report.unbound_count, 0, "{name}");
            let finding = report.findings.first().unwrap();
            assert_eq!(
                finding.intent_root_id.as_ref().map(V6Identity::as_str),
                Some("plan:system")
            );
            assert_eq!(
                finding.observed_root_id.as_ref().map(V6Identity::as_str),
                Some("observed:codebase")
            );
            assert_eq!(finding.raw_intent_depth, Some(1));
            assert_eq!(
                finding.raw_observed_depth,
                Some(u32::try_from(intermediate_kinds.len() + 1).unwrap()),
                "{name}"
            );
            assert_eq!(finding.normalized_intent_depth, finding.raw_intent_depth);
            assert_eq!(
                finding.normalized_observed_depth,
                finding.raw_observed_depth
            );
            assert_eq!(finding.normalized_intent_path, finding.raw_intent_path);
            assert_eq!(finding.normalized_observed_path, finding.raw_observed_path);
            assert!(finding.evidence_witnesses.len() >= intermediate_kinds.len() + 5);
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn invalid_or_unbound_roots_never_create_trivial_matches() {
        let base = rooted_shape_records(&[]);
        let snapshot = base
            .iter()
            .find_map(|record| match record {
                V6Record::ObservedElement(value) => Some(value.snapshot.clone()),
                _ => None,
            })
            .unwrap();

        let mut rootless = base.clone();
        rootless.retain(|record| {
            !matches!(record, V6Record::PlannedAssertion(value)
                if value.assertion_id.as_str() == "plan:system")
        });
        let rootless_report = intent_scaffold_coverage_report(&rootless, &context(), &snapshot)
            .containment_shape
            .unwrap();
        assert_eq!(rootless_report.matched_count, 0);
        assert_eq!(rootless_report.evaluated_count, 0);
        assert_eq!(rootless_report.unbound_count, 1);
        assert!(matches!(
            rootless_report.root_binding_status,
            elements_schema::IntentScaffoldRootBindingStatus::RootlessIntent
                | elements_schema::IntentScaffoldRootBindingStatus::InvalidIntentSet
        ));

        let mut missing_observed_root = base.clone();
        missing_observed_root.retain(|record| {
            !matches!(record, V6Record::ObservedElement(value)
                if value.id.as_str() == "observed:codebase")
        });
        let missing_report =
            intent_scaffold_coverage_report(&missing_observed_root, &context(), &snapshot)
                .containment_shape
                .unwrap();
        assert_eq!(
            missing_report.root_binding_status,
            elements_schema::IntentScaffoldRootBindingStatus::MissingObservedRoot
        );
        assert_eq!(missing_report.matched_count, 0);
        assert_eq!(missing_report.unbound_count, 1);

        let mut ambiguous_observed_root = base;
        let V6Record::ObservedElement(mut second_root) = ambiguous_observed_root
            .iter()
            .find(|record| {
                matches!(record, V6Record::ObservedElement(value)
                if value.id.as_str() == "observed:codebase")
            })
            .unwrap()
            .clone()
        else {
            unreachable!()
        };
        second_root.id = V6Identity::new("observed:codebase-two").unwrap();
        second_root.revision_id = V6Identity::new("observed-revision:codebase-two:1").unwrap();
        ambiguous_observed_root.push(V6Record::ObservedElement(finalize_observed(second_root)));
        let ambiguous_report =
            intent_scaffold_coverage_report(&ambiguous_observed_root, &context(), &snapshot)
                .containment_shape
                .unwrap();
        assert_eq!(
            ambiguous_report.root_binding_status,
            elements_schema::IntentScaffoldRootBindingStatus::AmbiguousObservedRoot
        );
        assert_eq!(ambiguous_report.matched_count, 0);
        assert_eq!(ambiguous_report.unbound_count, 1);

        let mut multiple_intent_roots = rooted_shape_records(&[]);
        let V6Record::PlannedAssertion(mut second_intent_root) = multiple_intent_roots
            .iter()
            .find(|record| {
                matches!(record, V6Record::PlannedAssertion(value)
                if value.assertion_id.as_str() == "plan:system")
            })
            .unwrap()
            .clone()
        else {
            unreachable!()
        };
        second_intent_root.id = V6Identity::new("assertion-revision:second-root:1").unwrap();
        second_intent_root.assertion_id = V6Identity::new("plan:second-root").unwrap();
        multiple_intent_roots.push(V6Record::PlannedAssertion(finalize_assertion(
            second_intent_root,
        )));
        let multiple_report =
            intent_scaffold_coverage_report(&multiple_intent_roots, &context(), &snapshot)
                .containment_shape
                .unwrap();
        assert_eq!(multiple_report.matched_count, 0);
        assert!(matches!(
            multiple_report.root_binding_status,
            elements_schema::IntentScaffoldRootBindingStatus::MultipleIntentRoots
                | elements_schema::IntentScaffoldRootBindingStatus::InvalidIntentSet
        ));

        let mut stale_root = rooted_shape_records(&[]);
        for record in &mut stale_root {
            if let V6Record::ObservedElement(value) = record
                && value.id.as_str() == "observed:codebase"
            {
                value.snapshot.snapshot_id = V6Identity::new("snapshot:stale").unwrap();
                *value = finalize_observed(value.clone());
            }
        }
        let stale_report = intent_scaffold_coverage_report(&stale_root, &context(), &snapshot)
            .containment_shape
            .unwrap();
        assert_eq!(
            stale_report.root_binding_status,
            elements_schema::IntentScaffoldRootBindingStatus::StaleObservedRoot
        );
        assert_eq!(stale_report.matched_count, 0);

        let mut self_anchored = rooted_shape_records(&[]);
        let root_state = self_anchored
            .iter()
            .find_map(|record| match record {
                V6Record::ObservedElement(value) if value.id.as_str() == "observed:codebase" => {
                    Some((value.id.clone(), value.content_witness.clone()))
                }
                _ => None,
            })
            .unwrap();
        for record in &mut self_anchored {
            if let V6Record::Correspondence(value) = record {
                value.selected_primary_element_id = Some(root_state.0.clone());
                value.candidates[0].observed_element_id = root_state.0.clone();
                value.candidates[0].observed_state_witness = root_state.1.clone();
                *value = finalize_correspondence(value.clone());
            }
        }
        let self_anchored_report =
            intent_scaffold_coverage_report(&self_anchored, &context(), &snapshot)
                .containment_shape
                .unwrap();
        assert_eq!(self_anchored_report.matched_count, 0);
        assert_eq!(self_anchored_report.indeterminate_count, 1);
        assert_eq!(self_anchored_report.evaluated_count, 0);

        let project_context: ApplicabilityContext =
            serde_json::from_value(serde_json::json!({"project_id": "project:test"})).unwrap();
        let mut incomplete = rooted_shape_records(&[]);
        for record in &mut incomplete {
            if let V6Record::ObservedRelationship(value) = record {
                value.applicability.semantic_plane = Some(V6Identity::new("semantic").unwrap());
                *value = finalize_observed_relationship(value.clone());
            }
        }
        let incomplete_report =
            intent_scaffold_coverage_report(&incomplete, &project_context, &snapshot)
                .containment_shape
                .unwrap();
        assert_eq!(incomplete_report.matched_count, 0);
        assert_eq!(incomplete_report.indeterminate_count, 1);

        let mut unsupported = rooted_shape_records(&[]);
        for record in &mut unsupported {
            if let V6Record::ObservedRelationship(value) = record {
                value.relationship_type_id =
                    elements_schema::RelationshipTypeId::new("vendor/contains").unwrap();
                *value = finalize_observed_relationship(value.clone());
            }
        }
        let unsupported_report =
            intent_scaffold_coverage_report(&unsupported, &context(), &snapshot)
                .containment_shape
                .unwrap();
        assert_eq!(unsupported_report.matched_count, 0);
        assert_eq!(unsupported_report.indeterminate_count, 1);
    }

    #[test]
    fn retired_task_workflow_operations_are_rejected_at_the_wire_boundary() {
        for operation in ["orient", "get_change_contract", "check_proposed_change"] {
            assert!(
                serde_json::from_value::<WorkflowRequest>(serde_json::json!({
                    "schema_version": WORKFLOW_SCHEMA_VERSION,
                    "operation": operation
                }))
                .is_err(),
                "retired workflow operation {operation:?} still decodes"
            );
        }
    }

    #[test]
    fn concise_and_expert_roles_share_authority_but_expert_preserves_trace() {
        let records = records();
        let changes = changes();
        let mut workflow = request(WorkflowOperationRequest::ExplainViolation {
            reconciliation_revision_id: "reconciliation-revision:system-local:1".into(),
        });
        workflow.detail = WorkflowDetail::Concise;
        let concise = execute_dataset(
            WorkflowDataset {
                v6_records: &records,
                change_records: &changes,
            },
            &workflow,
        )
        .unwrap();
        workflow.detail = WorkflowDetail::Expert;
        let expert = execute_dataset(
            WorkflowDataset {
                v6_records: &records,
                change_records: &changes,
            },
            &workflow,
        )
        .unwrap();
        assert_eq!(concise.authority, expert.authority);
        assert!(concise.retrieval_trace.is_empty());
        assert!(!expert.retrieval_trace.is_empty());
        assert!(expert.items.iter().any(|item| {
            matches!(item, WorkflowItem::Correspondence(value)
                if !value.candidates.is_empty() && !value.input_witnesses.is_empty())
        }));
        assert!(expert.items.iter().any(|item| {
            matches!(item, WorkflowItem::ElementChange(value)
                if value.native_id() == "change:api:v3")
        }));
        assert!(expert.items.iter().any(|item| {
            matches!(item, WorkflowItem::ElementChange(value)
                if value.native_id() == "amendment:api-stale")
        }));
        assert_eq!(
            expert.authority.causal_metadata_record_families,
            ["element_change", "bead_reference"]
        );
        assert!(
            !expert
                .authority
                .authoritative_record_families
                .contains(&"bead_reference")
        );
        assert!(expert.retrieval_trace.iter().any(|trace| {
            trace.record_type == "causal_element_change_metadata"
                && trace.record_id == "change:api:v3"
        }));
    }

    fn assert_concise_conformance_matrix(rows: &[&ArchitectureProjectionRow]) {
        let system = rows
            .iter()
            .find(|row| {
                row.assertion
                    .as_ref()
                    .is_some_and(|value| value.assertion_id == "plan:system")
                    && row.presentation_kind == ArchitecturePresentationKind::PlannedConstituent
            })
            .unwrap();
        assert_eq!(system.lifecycle, Some(AssertionLifecycle::Accepted));
        assert!(system.normative);
        assert_eq!(
            system.relationship_constraint,
            ArchitectureRelationshipConstraint::Unconstrained
        );
        assert_eq!(
            system.direct_conformance.state,
            Some(ReconciliationState::Satisfied)
        );
        assert_eq!(
            system.direct_conformance.evidence_state,
            ArchitectureEvidenceState::ConfirmedPresent
        );
        assert_eq!(
            system.aggregate_conformance.state,
            Some(ReconciliationState::Indeterminate)
        );
        assert_eq!(
            system.aggregate_conformance.evidence_state,
            ArchitectureEvidenceState::Indeterminate
        );

        let proposed = rows
            .iter()
            .find(|row| row.lifecycle == Some(AssertionLifecycle::Proposed))
            .unwrap();
        assert!(!proposed.normative);
        assert_eq!(
            proposed.direct_conformance.evidence_state,
            ArchitectureEvidenceState::NotEvaluated
        );
        let prohibited = rows
            .iter()
            .find(|row| {
                row.relationship_constraint == ArchitectureRelationshipConstraint::Prohibited
            })
            .unwrap();
        assert_eq!(
            prohibited.direct_conformance.evidence_state,
            ArchitectureEvidenceState::ConfirmedAbsence
        );
        let required = rows
            .iter()
            .find(|row| row.relationship_constraint == ArchitectureRelationshipConstraint::Required)
            .unwrap();
        assert_eq!(
            required.direct_conformance.evidence_state,
            ArchitectureEvidenceState::Missing
        );
    }

    fn assert_concise_constituent_kinds(records: &[V6Record], rows: &[&ArchitectureProjectionRow]) {
        let unplanned = rows
            .iter()
            .find(|row| row.presentation_kind == ArchitecturePresentationKind::UnplannedConstituent)
            .unwrap();
        assert!(unplanned.assertion.is_none());
        assert_eq!(
            unplanned.observed.as_ref().unwrap().element_id,
            "el:unplanned"
        );
        let ellipsis = rows
            .iter()
            .find(|row| row.presentation_kind == ArchitecturePresentationKind::LevelSkipEllipsis)
            .unwrap();
        assert!(ellipsis.presentation_only);
        assert_eq!(ellipsis.parent_id.as_deref(), Some("plan:system"));
        assert_eq!(ellipsis.descendant_id.as_deref(), Some("plan:function"));
        assert!(ellipsis.observed.is_none());
        assert!(
            records
                .iter()
                .filter(|record| matches!(record, V6Record::ObservedElement(_)))
                .all(|record| {
                    let V6Record::ObservedElement(value) = record else {
                        unreachable!()
                    };
                    value.id.as_str() != ellipsis.id
                })
        );
    }

    #[test]
    fn concise_architecture_projection_preserves_every_open_world_distinction() {
        let records = architecture_matrix_records();
        let before = serde_json::to_vec(&records).unwrap();
        let evaluator =
            V6ArchitectureEvaluator::new(WorkflowDataset::records_only(&records)).unwrap();
        let items = evaluator.node(&[], Some(&context()));
        assert_eq!(before, serde_json::to_vec(&records).unwrap());
        assert!(
            items
                .iter()
                .all(|item| { matches!(item, WorkflowItem::ArchitectureProjection(_)) })
        );
        let rows = items
            .iter()
            .filter_map(|item| match item {
                WorkflowItem::ArchitectureProjection(value) => Some(value),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_concise_conformance_matrix(&rows);
        assert_concise_constituent_kinds(&records, &rows);

        let mut reversed = records.clone();
        reversed.reverse();
        let reordered =
            V6ArchitectureEvaluator::new(WorkflowDataset::records_only(&reversed)).unwrap();
        assert_eq!(items, reordered.node(&[], Some(&context())));
        assert_eq!(
            evaluator.source_content_witness(),
            reordered.source_content_witness()
        );
    }

    #[test]
    fn reconciliation_freshness_is_explicit_for_missing_and_stale_observations() {
        let records = records();
        let current = records
            .iter()
            .find_map(|record| match record {
                V6Record::ObservedElement(value) => Some(value.snapshot.clone()),
                _ => None,
            })
            .unwrap();
        assert_eq!(
            freshness_report(&records, Some(&current)).status,
            WorkflowFreshness::Current
        );

        let mut later = current;
        later.snapshot_id = V6Identity::new("snapshot:later").unwrap();
        later.content_witness = ContentWitness::new(format!("sha256:{}", "9".repeat(64))).unwrap();
        assert_eq!(
            freshness_report(&records, Some(&later)).status,
            WorkflowFreshness::Stale
        );
        assert_eq!(
            freshness_report(&[], Some(&later)).status,
            WorkflowFreshness::Indeterminate
        );
    }

    #[test]
    fn reconciliation_freshness_ignores_retained_superseded_correspondence_heads() {
        let source = records();
        let assertion = source
            .iter()
            .find(|record| matches!(record, V6Record::PlannedAssertion(_)))
            .cloned()
            .unwrap();
        let observed = source
            .iter()
            .find(|record| matches!(record, V6Record::ObservedElement(_)))
            .cloned()
            .unwrap();
        let original = source
            .iter()
            .find_map(|record| match record {
                V6Record::Correspondence(value) => Some(value.clone()),
                _ => None,
            })
            .unwrap();

        let mut historical = original.clone();
        historical.snapshot.snapshot_id = V6Identity::new("snapshot:0.1.7").unwrap();
        historical.snapshot.content_witness =
            ContentWitness::new(format!("sha256:{}", "7".repeat(64))).unwrap();
        historical.candidates.push(CorrespondenceCandidate {
            observed_element_id: V6Identity::new("el:historical-only").unwrap(),
            observed_state_witness: ContentWitness::new(format!("sha256:{}", "8".repeat(64)))
                .unwrap(),
            disposition: CorrespondenceCandidateDisposition::Stale,
            confidence: 0.0,
            rationale: V6Identity::new("historical-only").unwrap(),
        });
        historical.content_witness =
            compute_v6_content_witness(&V6Record::Correspondence(historical.clone())).unwrap();

        let mut current = original.clone();
        current.revision = 2;
        current.revision_id = V6Identity::new("correspondence-revision:system:2").unwrap();
        current.snapshot.snapshot_id = V6Identity::new("snapshot:0.1.9").unwrap();
        current.snapshot.content_witness =
            ContentWitness::new(format!("sha256:{}", "9".repeat(64))).unwrap();
        current.supersedes = Some(CorrespondenceSupersessionAnchor {
            predecessor_correspondence_id: historical.correspondence_id.clone(),
            predecessor_revision_id: historical.revision_id.clone(),
            predecessor_content_witness: historical.content_witness.clone(),
            predecessor_selected_primary_element_id: historical
                .selected_primary_element_id
                .clone()
                .unwrap(),
            predecessor_observed_state_witness: historical.candidates[0]
                .observed_state_witness
                .clone(),
            predecessor_snapshot: historical.snapshot.clone(),
        });
        current.content_witness =
            compute_v6_content_witness(&V6Record::Correspondence(current.clone())).unwrap();

        let mut current_observed = observed;
        if let V6Record::ObservedElement(value) = &mut current_observed {
            value.snapshot = current.snapshot.clone();
        }
        let records = vec![
            assertion,
            current_observed,
            V6Record::Correspondence(historical),
            V6Record::Correspondence(current.clone()),
        ];

        let report = freshness_report(&records, Some(&current.snapshot));
        assert_eq!(report.status, WorkflowFreshness::Current);
        assert_eq!(
            report.snapshot_ids,
            vec![current.snapshot.snapshot_id.to_string()]
        );
        assert_eq!(
            report.snapshot_witnesses,
            vec![current.snapshot.content_witness.to_string()]
        );
    }
}
