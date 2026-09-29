//! Language bindings for viewer session protocol version 1.

use elements_schema::{
    AffectedObservedTarget, ApplicabilityContext, AssertionLifecycle, ChangeApplicability,
    CorrespondenceChangeAnchor, DependencyEvidence, IntentScaffoldCoverageReport,
    ObservedElementRecord, PlannedArchitectureAssertion, PlannedAssertionChangeAnchor,
    ReconciliationAspect, ReconciliationChangeAnchor, ReconciliationRecord, ReconciliationState,
    RelationshipReference, RetainedCheckpointQueryRequest, RetainedCheckpointQueryResponse,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const PROTOCOL_NAME: &str = "elements-viewer-session";
pub const PROTOCOL_MAJOR: u32 = 1;
pub const PROTOCOL_MINOR: u32 = 2;
pub const MAX_FRAME_BYTES: usize = elements_schema::MAX_SESSION_FRAME_BYTES;

pub mod error_code {
    pub const PARSE_ERROR: i32 = -32700;
    pub const INVALID_REQUEST: i32 = -32600;
    pub const METHOD_NOT_FOUND: i32 = -32601;
    pub const INVALID_PARAMS: i32 = -32602;
    pub const INTERNAL_ERROR: i32 = -32603;
    pub const NOT_INITIALIZED: i32 = -32002;
    pub const INCOMPATIBLE_PROTOCOL: i32 = -32003;
    pub const REVISION_CONFLICT: i32 = -32001;
    pub const REQUEST_CANCELLED: i32 = -32800;
}

pub mod method {
    pub const INITIALIZE: &str = "initialize";
    pub const OPEN: &str = "session/open";
    pub const HIERARCHY: &str = "view/hierarchy";
    pub const NODE: &str = "view/node";
    pub const PLAN_HIERARCHY: &str = "view/planHierarchy";
    pub const PLAN_NODE: &str = "view/planNode";
    pub const ELEMENT_CHANGE: &str = "view/elementChange";
    pub const GRAPH: &str = "view/graph";
    pub const GRAPH_PATH: &str = "view/graphPath";
    pub const SEARCH: &str = "view/search";
    pub const FILTERS: &str = "view/filters";
    pub const CYCLES: &str = "analysis/cycles";
    pub const HOTSPOTS: &str = "analysis/hotspots";
    pub const LAYERS: &str = "analysis/layers";
    pub const REFRESH: &str = "session/refresh";
    pub const IMPACT: &str = "analysis/impact";
    pub const RECONCILE: &str = "analysis/reconcile";
    pub const PLAN_MIGRATION_AUDIT: &str = "analysis/planMigrationAudit";
    pub const V6_PROPOSE_ARCHITECTURE: &str = "workflow/proposeArchitecture";
    pub const V6_REVIEW_ARCHITECTURE_PROPOSAL: &str = "workflow/reviewArchitectureProposal";
    pub const V6_RECONCILE: &str = "workflow/reconcile";
    pub const V6_EXPLAIN_VIOLATION: &str = "workflow/explainViolation";
    pub const V6_SHOW_LENS: &str = "workflow/showLens";
    pub const PROVENANCE: &str = "view/provenance";
    pub const CANCEL: &str = "$/cancelRequest";
    pub const SHUTDOWN: &str = "shutdown";
    pub const EXIT: &str = "exit";
}

/// Canonical session routes negotiated through the operation registry.
///
/// The slash-delimited names in [`method`] remain temporary compatibility
/// aliases for clients that negotiated the original viewer protocol.
pub mod canonical_method {
    pub const ARCHITECTURE_ASSERTION_LIST: &str = "architecture.assertion.list";
    pub const ARCHITECTURE_ASSERTION_SHOW: &str = "architecture.assertion.show";
    pub const ARCHITECTURE_INTENT_VIEW: &str = "architecture.intent.view";
    pub const ARCHITECTURE_INTENT_DERIVE: &str = "architecture.intent.derive";
    pub const ARCHITECTURE_INTENT_PIN: &str = "architecture.intent.pin";
    pub const ARCHITECTURE_INTENT_ACCEPT: &str = "architecture.intent.accept";
    pub const ARCHITECTURE_CORRESPONDENCE_RESOLVE: &str = "architecture.correspondence.resolve";
    pub const ARCHITECTURE_CORRESPONDENCE_RESOLVE_BATCH: &str =
        "architecture.correspondence.resolve_batch";
    pub const ARCHITECTURE_EXPLAIN: &str = "architecture.explain";
    pub const ARCHITECTURE_LENS_LIST: &str = "architecture.lens.list";
    pub const ARCHITECTURE_RECONCILE: &str = "architecture.reconcile";
    pub const ARCHITECTURE_RECONCILIATION_CHECKPOINT_LIST: &str =
        "architecture.reconciliation.checkpoint.list";
    pub const ARCHITECTURE_RECONCILIATION_LIST: &str = "architecture.reconciliation.list";
    pub const CHANGE_INSPECT: &str = "change.inspect";
    pub const STRUCTURAL_CYCLES: &str = "structural.cycles";
    pub const STRUCTURAL_GRAPH: &str = "structural.graph";
    pub const STRUCTURAL_IMPACT: &str = "structural.impact";
    pub const STRUCTURAL_CURRENT: &str = "structural.current";
    pub const STRUCTURAL_LAYERS: &str = "structural.layers";
    pub const STRUCTURAL_NODE: &str = "structural.node";
    pub const STRUCTURAL_SCAFFOLD_REFRESH: &str = "structural.scaffold.refresh";
    pub const STRUCTURAL_SEARCH: &str = "structural.search";
    pub const STRUCTURAL_SUMMARY: &str = "structural.summary";
    /// Apply or preview a repository-authorized bulk snapshot artifact.
    ///
    /// The request carries only the path-free artifact handle. Artifact bytes
    /// stay in the repository bulk store and never cross the session frame.
    pub const SNAPSHOT_MIGRATE_BULK: &str = "snapshot.migrate.bulk";
}

pub mod event {
    pub const INITIALIZATION_PROGRESS: &str = "session/initializationProgress";
    pub const PROGRESS: &str = "$/progress";
    pub const MODEL_CHANGED: &str = "session/modelChanged";
    pub const FRESHNESS_CHANGED: &str = "session/freshnessChanged";
    pub const DIAGNOSTICS: &str = "session/diagnostics";
    pub const RECONCILIATION_CHANGED: &str = "session/reconciliationChanged";
    pub const REFRESH_COMPLETE: &str = "session/refreshComplete";
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Version {
    pub major: u32,
    pub minor: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionRange {
    pub min: Version,
    pub max: Version,
}

pub const SUPPORTED_VERSIONS: VersionRange = VersionRange {
    min: Version { major: 1, minor: 2 },
    max: Version { major: 1, minor: 2 },
};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Message {
    pub jsonrpc: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<RequestId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ResponseError>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RequestId {
    Number(i64),
    String(String),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResponseError {
    pub code: i32,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<ErrorData>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorData {
    pub kind: String,
    pub retryable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InitializeParams {
    pub protocol_name: String,
    pub supported_versions: VersionRange,
    pub client: PeerInfo,
    #[serde(default)]
    pub capabilities: ClientCapabilities,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InitializeResult {
    pub protocol_name: String,
    pub negotiated_version: Version,
    pub server: PeerInfo,
    pub capabilities: ServerCapabilities,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerInfo {
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientCapabilities {
    #[serde(default)]
    pub progress_events: bool,
    #[serde(default)]
    pub invalidation_events: bool,
    #[serde(default)]
    pub progressive_hierarchy: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)] // Each independent wire capability is negotiated separately.
pub struct ServerCapabilities {
    #[serde(default)]
    pub cancellation: bool,
    #[serde(default)]
    pub pagination: bool,
    #[serde(default)]
    pub refresh: bool,
    #[serde(default)]
    pub impact: bool,
    #[serde(default)]
    pub freshness: bool,
    #[serde(default)]
    pub reconciliation: bool,
    #[serde(default)]
    pub progressive_hierarchy: bool,
    #[serde(default)]
    pub element_change_history: bool,
    /// Major-versioned payload contracts required by the paired viewer.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub projection_contracts: Vec<String>,
    /// Version of the application-owned structural operation registry.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub structural_registry_version: String,
    /// Registry-derived structural operations negotiated independently from
    /// the retained legacy capability booleans.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub structural_operations: Vec<StructuralOperationCapability>,
}

/// One transport-neutral projection of a registered structural operation.
///
/// String-valued contracts and behaviors remain owned by the application
/// registry. The session protocol preserves them without coupling to registry
/// implementation enums.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructuralOperationCapability {
    /// Stable registry operation identity.
    pub operation_id: String,
    /// Shared application service that owns behavior for every transport.
    pub application_service: String,
    /// Versioned input contract identity.
    pub input_contract: String,
    /// Versioned output contract identity.
    pub output_contract: String,
    /// Registry-defined mutability class.
    pub mutability: String,
    /// Maximum items returned or accepted by one operation call, when bounded
    /// by an item count.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maximum_items: Option<usize>,
    /// Maximum serialized bytes returned or accepted by one operation call,
    /// when bounded by a byte count.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maximum_bytes: Option<usize>,
    /// Whether the operation supports a registry-defined continuation cursor.
    pub supports_continuation: bool,
    /// Registry-defined freshness behavior.
    pub freshness: String,
    /// Registry-defined evidence capability.
    pub evidence: String,
    /// Canonical transport binding for this negotiated session operation.
    pub canonical_transport: String,
    /// Compatibility spellings that preserve the canonical operation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<StructuralOperationAlias>,
}

/// One compatibility spelling for a canonical structural operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructuralOperationAlias {
    pub name: String,
    pub hidden: bool,
    pub deprecated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenParams {
    pub input: String,
    #[serde(default)]
    pub annotations: Vec<String>,
}

/// Protocol 1.2 envelope for one transport-independent v6 workflow.
///
/// `request`, `v6_records`, and `change_records` retain their native wire
/// contracts. The session adapter validates and delegates them to the shared
/// Elements application workflow without persisting any supplied record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V6WorkflowParams {
    pub session_id: String,
    #[serde(default)]
    pub revision: u64,
    pub request: Value,
    #[serde(default)]
    pub v6_records: Option<Vec<Value>>,
    #[serde(default)]
    pub change_records: Option<Vec<Value>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V6WorkflowResult {
    pub revision: u64,
    pub data: Value,
}

/// Native Specification 6 authority supplied to one canonical assertion query.
///
/// Retained Specification 5 intent is intentionally not accepted here. The
/// canonical 1.2 methods consume only strict native v6 records and immutable
/// Element-change history; `view/planHierarchy` and `view/planNode` remain the
/// compatibility/history surface for retained v5 intent.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchitectureAssertionAuthority {
    pub v6_records: Vec<Value>,
    #[serde(default)]
    pub change_records: Vec<Value>,
}

/// Machine-readable filters for the canonical assertion list.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchitectureAssertionFilters {
    /// Return roots when absent, or rows whose planned parent has this exact ID.
    pub parent_id: Option<String>,
    #[serde(default)]
    pub lifecycle: Vec<AssertionLifecycle>,
    #[serde(default)]
    pub presentation_kind: Vec<ArchitecturePresentationKind>,
    #[serde(default)]
    pub relationship_constraint: Vec<ArchitectureRelationshipConstraint>,
    /// Matches either direct or aggregate evidence without collapsing them.
    #[serde(default)]
    pub evidence_state: Vec<ArchitectureEvidenceState>,
}

/// Parameters for protocol 1.2 `architecture.assertion.list`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchitectureAssertionListParams {
    pub session_id: String,
    #[serde(default)]
    pub revision: u64,
    #[serde(default)]
    pub assertion_ids: Vec<String>,
    #[serde(default)]
    pub applicability: Option<ApplicabilityContext>,
    #[serde(default)]
    pub filters: ArchitectureAssertionFilters,
    /// Optional inline authority for isolated callers and tests. When absent,
    /// the Rust session resolves its native v6 and change authorities from the
    /// repository opened by `session/open`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority: Option<ArchitectureAssertionAuthority>,
    #[serde(flatten)]
    pub page: PageParams,
}

/// Parameters for protocol 1.2 `architecture.assertion.show`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchitectureAssertionShowParams {
    pub session_id: String,
    #[serde(default)]
    pub revision: u64,
    /// Stable assertion ID, exact assertion revision ID, projected row ID, or
    /// exact observed ID/revision for an open-world row.
    pub id: String,
    #[serde(default)]
    pub applicability: Option<ApplicabilityContext>,
    /// Optional inline authority; production clients normally rely on the
    /// Rust-owned repository authority established by `session/open`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority: Option<ArchitectureAssertionAuthority>,
    #[serde(flatten)]
    pub page: PageParams,
}

/// Canonical assertion-query response schema.
pub const ARCHITECTURE_ASSERTION_QUERY_SCHEMA_VERSION: &str =
    "elements.architecture.assertion-query/1.0";

/// Kind of one native Specification 6 architecture presentation row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchitecturePresentationKind {
    PlannedConstituent,
    PlannedConstraint,
    UnplannedConstituent,
    LevelSkipEllipsis,
}

/// Explicit relationship semantics; clients never infer these from prose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchitectureRelationshipConstraint {
    Required,
    Prohibited,
    Unconstrained,
    NotApplicable,
}

/// Coverage-aware evidence state; incomplete observation never becomes absence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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

/// Exact retained record backing one direct or aggregate conformance label.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

/// Exact planned assertion reference retained by a presentation row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchitectureAssertionReference {
    pub assertion_id: String,
    pub revision_id: String,
    pub content_witness: String,
    pub rationale: String,
}

/// Exact observed record reference retained by a presentation row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchitectureObservedReference {
    pub element_id: String,
    pub revision_id: String,
    pub content_witness: String,
}

/// Lossless typed projection of the native evaluator's architecture row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchitectureAssertionProjection {
    pub id: String,
    pub presentation_kind: ArchitecturePresentationKind,
    /// Presentation-only rows are never valid focus or persistence identities.
    pub presentation_only: bool,
    pub display_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub descendant_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assertion: Option<ArchitectureAssertionReference>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed: Option<ArchitectureObservedReference>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lifecycle: Option<AssertionLifecycle>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_kind: Option<String>,
    pub normative: bool,
    pub applicability: String,
    pub relationship_constraint: ArchitectureRelationshipConstraint,
    pub direct_conformance: ArchitectureConformanceProjection,
    pub aggregate_conformance: ArchitectureConformanceProjection,
    pub source_witnesses: Vec<String>,
    /// Exact number of native projected children available through a list call
    /// whose `filters.parent_id` is this row's stable assertion identity.
    #[serde(default)]
    pub total_children: usize,
    /// Number of pre-pagination children in the constituent presentation
    /// category after applying the query's authority, applicability, lifecycle,
    /// presentation-kind, relationship, evidence, and focus filters.
    #[serde(default)]
    pub constituent_children: usize,
    /// Number of pre-pagination `planned_constraint` children after applying
    /// the same active query filters as `constituent_children`.
    #[serde(default)]
    pub constraint_children: usize,
    /// True when children exist but are intentionally omitted from this
    /// progressively disclosed row.
    #[serde(default)]
    pub children_truncated: bool,
}

/// One query item pairing a native raw assertion, when present, with the exact
/// evaluator projection. Open-world observed rows intentionally have no raw
/// planned assertion and are not violations.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ArchitectureAssertionItem {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_assertion: Option<PlannedArchitectureAssertion>,
    /// Exact native observed record for a matched or open-world constituent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_observed: Option<ObservedElementRecord>,
    pub projection: ArchitectureAssertionProjection,
}

/// Native-only assertion query payload shared by list and show.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ArchitectureAssertionQuery {
    pub schema_version: String,
    pub authority: String,
    pub source_content_witness: String,
    /// Typed active intent-set profile. A non-concrete profile is returned
    /// alongside inspectable rows so clients cannot mistake legacy/rootless
    /// data for an active flat hierarchy.
    #[serde(default)]
    pub intent_set: Option<Value>,
    pub items: Vec<ArchitectureAssertionItem>,
}

/// Bounded protocol 1.2 result for canonical assertion list/show.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ArchitectureAssertionQueryResult {
    pub revision: u64,
    pub data: ArchitectureAssertionQuery,
    pub next_page_token: Option<String>,
    pub truncated: bool,
}

/// Filters for exact retained Specification 6 reconciliation revisions.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchitectureReconciliationFilters {
    #[serde(default)]
    pub revision_ids: Vec<String>,
    #[serde(default)]
    pub planned_assertion_revision_ids: Vec<String>,
    #[serde(default)]
    pub aspects: Vec<ReconciliationAspect>,
    #[serde(default)]
    pub states: Vec<ReconciliationState>,
}

/// Parameters for protocol 1.2 `architecture.reconciliation.list`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchitectureReconciliationListParams {
    pub session_id: String,
    #[serde(default)]
    pub revision: u64,
    #[serde(default)]
    pub filters: ArchitectureReconciliationFilters,
    /// Optional inline authority for isolated callers and conformance tests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority: Option<ArchitectureAssertionAuthority>,
    #[serde(flatten)]
    pub page: PageParams,
}

/// Exact retained reconciliation plus the stable gate classification that
/// consumers otherwise would have to reconstruct from its typed state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchitectureReconciliationItem {
    pub record: ReconciliationRecord,
    pub hard_gate: bool,
    /// Derived freshness of the retained record's source snapshot relative to
    /// the current native observation authority.
    #[serde(default)]
    pub snapshot_state: String,
    /// Applicability comparison against the query context. `not_requested`
    /// is explicit when the caller did not supply one.
    #[serde(default)]
    pub applicability_state: String,
}

/// Bounded native reconciliation-history result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ArchitectureReconciliationListResult {
    pub revision: u64,
    pub authority: String,
    pub source_content_witness: String,
    pub items: Vec<ArchitectureReconciliationItem>,
    pub next_page_token: Option<String>,
    pub truncated: bool,
}

/// Canonical retained checkpoint discovery parameters.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetainedCheckpointListParams {
    pub session_id: String,
    #[serde(default)]
    pub revision: u64,
    #[serde(default)]
    pub query: RetainedCheckpointQueryRequest,
}

/// Session revision plus the transport-neutral retained query result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetainedCheckpointListResult {
    pub revision: u64,
    pub data: RetainedCheckpointQueryResponse,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenResult {
    pub session_id: String,
    pub revision: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageParams {
    pub page_token: Option<String>,
    pub page_size: Option<u32>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ViewParams {
    pub session_id: String,
    #[serde(default)]
    pub revision: u64,
    #[serde(default)]
    pub scope: String,
    #[serde(default)]
    pub kinds: Vec<String>,
    #[serde(default)]
    pub path_prefix: String,
    #[serde(default)]
    pub language: String,
    pub is_test: Option<bool>,
    pub is_generated: Option<bool>,
    #[serde(default)]
    pub layer: String,
    pub in_cycle: Option<bool>,
    #[serde(default)]
    pub package: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(flatten)]
    pub page: PageParams,
}

/// Parameters for one progressively disclosed level of the structural tree.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HierarchyParams {
    #[serde(flatten)]
    pub view: ViewParams,
    /// When absent, return canonical hierarchy roots, which have no primary
    /// parent. When present, return only this element's direct structural
    /// children. An empty string is a present, invalid element identity rather
    /// than an alias for an absent root selector.
    pub parent_id: Option<String>,
}

/// Parameters for one progressively disclosed level of the planned architecture tree.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanHierarchyParams {
    pub session_id: String,
    #[serde(default)]
    pub revision: u64,
    pub parent_id: Option<String>,
    #[serde(default)]
    pub lifecycle: Vec<String>,
    #[serde(default)]
    pub specificity: Vec<String>,
    #[serde(default)]
    pub actionable_only: bool,
    #[serde(default)]
    pub repository: String,
    #[serde(default)]
    pub branch: String,
    #[serde(default)]
    pub profile: String,
    #[serde(default)]
    pub environment: String,
    #[serde(flatten)]
    pub page: PageParams,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphParams {
    #[serde(flatten)]
    pub view: ViewParams,
    pub root_id: Option<String>,
    pub depth: Option<u32>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathParams {
    #[serde(flatten)]
    pub view: ViewParams,
    pub from_id: String,
    pub to_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterParams {
    pub session_id: String,
    #[serde(default)]
    pub revision: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenanceParams {
    #[serde(flatten)]
    pub node: NodeParams,
    pub field: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeParams {
    pub session_id: String,
    #[serde(default)]
    pub revision: u64,
    pub id: String,
    #[serde(flatten)]
    pub page: PageParams,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanNodeParams {
    pub session_id: String,
    #[serde(default)]
    pub revision: u64,
    pub id: String,
    #[serde(default)]
    pub repository: String,
    #[serde(default)]
    pub branch: String,
    #[serde(default)]
    pub profile: String,
    #[serde(default)]
    pub environment: String,
    #[serde(flatten)]
    pub page: PageParams,
}

/// Parameters for inspecting one immutable Specification 5.0 Element change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElementChangeParams {
    pub session_id: String,
    #[serde(default)]
    pub revision: u64,
    pub id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub project_id: String,
    /// Optional authoritative ledger path. Relative paths resolve from the
    /// session repository/artifact root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_ledger: Option<String>,
    #[serde(flatten)]
    pub page: PageParams,
}

/// Parameters for a bounded, read-only Specification 5.0 migration audit.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanMigrationAuditParams {
    pub session_id: String,
    #[serde(default)]
    pub revision: u64,
    /// Optional repository-bounded intent path. The session's adjacent
    /// canonical intent artifact is authoritative when this field is absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent_path: Option<String>,
    #[serde(flatten)]
    pub page: PageParams,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchParams {
    #[serde(flatten)]
    pub view: ViewParams,
    pub query: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefreshParams {
    pub session_id: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisParams {
    pub session_id: String,
    #[serde(default)]
    pub revision: u64,
    #[serde(default)]
    pub changed_ids: Vec<String>,
    #[serde(default)]
    pub repository: String,
    #[serde(default)]
    pub branch: String,
    #[serde(default)]
    pub profile: String,
    #[serde(default)]
    pub environment: String,
    #[serde(flatten)]
    pub page: PageParams,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImpactQueryParams {
    pub session_id: String,
    #[serde(default)]
    pub revision: u64,
    #[serde(default)]
    pub mode: String,
    pub base_ref: Option<String>,
    pub head_ref: Option<String>,
    pub max_depth: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchItem {
    pub id: String,
    pub kind: String,
    pub path: String,
    pub display_name: String,
    pub summary: String,
    pub match_field: String,
    pub primary_parent_id: String,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchProjection {
    pub query: String,
    pub results: Vec<SearchItem>,
    pub total_matches: usize,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SearchProjectionResult {
    pub revision: u64,
    pub data: SearchProjection,
    pub next_page_token: Option<String>,
    pub truncated: bool,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FiltersProjectionResult {
    pub revision: u64,
    pub data: FiltersProjection,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FiltersProjection {
    pub scopes: Vec<String>,
    pub kinds: Vec<String>,
    pub languages: Vec<String>,
    pub layers: Vec<String>,
    pub has_tests: bool,
    pub has_generated: bool,
    pub has_cycles: bool,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ImpactProjectionResult {
    pub revision: u64,
    pub data: ImpactProjection,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImpactRange {
    pub mode: String,
    pub base_ref: Option<String>,
    pub head_ref: Option<String>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangedFile {
    pub path: String,
    pub old_path: Option<String>,
    pub status: String,
    pub node_id: Option<String>,
    pub resolved: bool,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImpactedNode {
    pub id: String,
    pub path: String,
    pub kind: String,
    pub distance: usize,
    #[serde(default)]
    pub source_ids: Vec<String>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImpactSummary {
    pub files_changed: usize,
    pub files_unresolved: usize,
    pub nodes_changed: usize,
    pub blast_radius: usize,
    pub packages_affected: usize,
    pub tests_affected: usize,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImpactProjection {
    pub range: ImpactRange,
    pub max_depth: usize,
    pub changed_files: Vec<ChangedFile>,
    pub impacted_nodes: Vec<ImpactedNode>,
    pub impacted_packages: Vec<ImpactedNode>,
    pub affected_tests: Vec<ImpactedNode>,
    pub hotspots_touched: Vec<ImpactedNode>,
    pub cycles_touched: Vec<Vec<String>>,
    pub summary: ImpactSummary,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefreshResult {
    pub revision: u64,
    pub fresh: bool,
    pub freshness: String,
    #[serde(default)]
    pub report: FreshnessReport,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreshnessReport {
    pub current: bool,
    pub applicable: bool,
    #[serde(default)]
    pub applicability: String,
    #[serde(default)]
    pub artifacts: Vec<ArtifactAssessment>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactAssessment {
    pub id: String,
    pub kind: String,
    pub path: Option<String>,
    pub freshness: String,
    pub applicability: String,
    #[serde(default)]
    pub reasons: Vec<FreshnessReason>,
    #[serde(default)]
    pub refresh_actions: Vec<RefreshAction>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreshnessReason {
    pub code: String,
    pub message: String,
    #[serde(default)]
    pub related_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefreshAction {
    pub code: String,
    pub command: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ViewItem {
    pub id: String,
    pub kind: String,
    pub display_name: String,
    pub data: Option<Value>,
}

/// Bounded structural row returned by `view/hierarchy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HierarchyItem {
    pub id: String,
    pub kind: String,
    pub path: String,
    pub display_name: String,
    #[serde(default)]
    pub children: Vec<HierarchyItem>,
    pub total_children: usize,
    #[serde(default)]
    pub children_truncated: bool,
}

/// Bounded planned-architecture row returned by `view/planHierarchy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanHierarchyItem {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub plan_kind: String,
    pub specificity: String,
    pub lifecycle: String,
    pub realization: String,
    #[serde(default)]
    pub current_revision_id: String,
    #[serde(default)]
    pub content_witness: String,
    #[serde(default)]
    pub availability: String,
    #[serde(default)]
    pub applicability_state: String,
    #[serde(default)]
    pub primary_status: String,
    #[serde(default)]
    pub primary_observed_id: String,
    pub parent_id: Option<String>,
    #[serde(default)]
    pub applicable: bool,
    #[serde(default)]
    pub conformance: String,
    #[serde(default)]
    pub actionable: bool,
    #[serde(default)]
    pub children: Vec<PlanHierarchyItem>,
    pub total_children: usize,
    #[serde(default)]
    pub children_truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalReference {
    pub reference_version: String,
    pub provider: String,
    pub record_kind: String,
    pub native_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub project_id: String,
}

/// Exact immutable planned-to-observed correspondence retained by one change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElementChangeAnchorProjection {
    pub observed_element_id: String,
    pub observed_state_witness: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub planned_element_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub planned_element_revision_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub realization_binding_revision_id: String,
}

/// Read-only projection of an original immutable Element change and its
/// non-destructively amended lifecycle.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ElementChangeProjection {
    pub schema_version: String,
    pub id: String,
    pub revision: u64,
    pub action: String,
    pub reason: String,
    pub provenance: String,
    pub producer: String,
    pub recorded_at: String,
    pub outcome: String,
    pub content_witness: String,
    pub availability: String,
    pub applicability: String,
    /// Exact typed applicability retained on the effective immutable change.
    pub applicability_context: ChangeApplicability,
    pub original_record: Value,
    pub effective_record: Value,
    #[serde(default)]
    pub anchors: Vec<ElementChangeAnchorProjection>,
    /// Specification 6 observed targets and before/after state witnesses.
    #[serde(default)]
    pub affected_observed_targets: Vec<AffectedObservedTarget>,
    /// Exact retained planned-assertion revisions addressed by the change.
    #[serde(default)]
    pub planned_assertion_anchors: Vec<PlannedAssertionChangeAnchor>,
    /// Exact retained correspondence revisions applicable to the change.
    #[serde(default)]
    pub correspondence_anchors: Vec<CorrespondenceChangeAnchor>,
    /// Exact retained reconciliation revisions applicable to the change.
    #[serde(default)]
    pub reconciliation_anchors: Vec<ReconciliationChangeAnchor>,
    #[serde(default)]
    pub bead_refs: Vec<ExternalReference>,
    /// Bead references are causal work metadata only. They are never
    /// architecture evidence or a completion/fulfillment conclusion.
    pub bead_refs_semantics: String,
    #[serde(default)]
    pub amendment_ids: Vec<String>,
    #[serde(default)]
    pub superseded_by: Vec<String>,
    #[serde(default)]
    pub invalidated: bool,
    #[serde(default)]
    pub stale: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ElementChangeResult {
    pub revision: u64,
    pub source_path: String,
    pub source_content_witness: String,
    pub data: ElementChangeProjection,
    /// Exact original and amendment records in append order for this change.
    pub history_records: Vec<Value>,
    pub total_history_records: usize,
    pub next_page_token: Option<String>,
    pub truncated: bool,
}

/// One legacy plan's closed Specification 5.0 migration disposition.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlanMigrationAuditItem {
    pub plan_id: String,
    pub source_schema_version: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub project_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub migration: Option<Value>,
    pub name: String,
    pub lifecycle: String,
    pub specificity: String,
    pub category: String,
    /// Compatibility alias for clients that name the closed category a disposition.
    pub disposition: String,
    #[serde(default)]
    pub reasons: Vec<String>,
    #[serde(default)]
    pub requires_human_review: bool,
    #[serde(default)]
    pub required_mapping_ids: Vec<String>,
    #[serde(default)]
    pub observed_ids: Vec<String>,
    #[serde(default)]
    pub overlap_plan_ids: Vec<String>,
    /// Compatibility alias preserving the same stable overlap identities.
    #[serde(default)]
    pub conflicting_plan_ids: Vec<String>,
}

/// Exact closed-category totals for the full, unpaged audit.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanMigrationAuditCounts {
    pub concrete_one_to_one_candidate: usize,
    pub missing_candidate: usize,
    pub multi_match_needing_decomposition: usize,
    pub overlap_needing_resolution: usize,
    pub unmapped_conceptual_record: usize,
    pub explicit_lifecycle_decision_needed: usize,
    pub composed_compatible: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlanMigrationAuditResult {
    pub revision: u64,
    pub schema_version: String,
    pub system_spec_version: String,
    pub read_only: bool,
    pub source_path: String,
    pub source_schema_versions: Vec<String>,
    pub planned_record_count: usize,
    pub counts: PlanMigrationAuditCounts,
    pub items: Vec<PlanMigrationAuditItem>,
    pub next_page_token: Option<String>,
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanRevisionProjection {
    pub id: String,
    pub revision: u64,
    pub content_witness: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub recorded_at: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub provenance: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub rationale: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RealizationDeclarationProjection {
    pub mechanism: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub element_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub semantic_locator: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selector: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PrimaryRealizationProjection {
    pub declaration: RealizationDeclarationProjection,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub binding_revision_id: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub observed_id: String,
    #[serde(default)]
    pub candidate_ids: Vec<String>,
    #[serde(default)]
    pub overlap_plan_ids: Vec<String>,
    pub freshness: String,
    pub applicability: String,
    #[serde(default)]
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupportingObservedEvidenceProjection {
    pub observed_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub observed_state_witness: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub role: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub rationale: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealizationWorkReferenceProjection {
    pub bead_ref: ExternalReference,
    pub role: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub rationale: String,
    pub provenance: String,
    pub recorded_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanLifecycleDecisionProjection {
    pub kind: String,
    pub rationale: String,
    pub provenance: String,
    pub recorded_at: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub replacement_id: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlanMappingProjection {
    pub id: String,
    pub mechanism: String,
    pub requirement: String,
    pub cardinality: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub observed_ids: Vec<String>,
    #[serde(default)]
    pub unresolved_ids: Vec<String>,
    #[serde(default)]
    pub ambiguous: bool,
    #[serde(default)]
    pub evidence: Vec<Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlanRelationshipProjection {
    pub id: String,
    pub source_id: String,
    pub target_id: String,
    pub kind: String,
    pub lifecycle: String,
    pub realization: String,
    #[serde(default)]
    pub observed_ids: Vec<String>,
    #[serde(default)]
    pub conformance: String,
    #[serde(default)]
    pub actionable: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlanNodeProjection {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub plan_kind: String,
    pub specificity: String,
    pub lifecycle: String,
    pub realization: String,
    #[serde(default)]
    pub schema_version: String,
    #[serde(default)]
    pub current_revision: Option<PlanRevisionProjection>,
    #[serde(default)]
    pub revision_count: u64,
    #[serde(default)]
    pub availability: String,
    pub parent_id: Option<String>,
    #[serde(default)]
    pub description: String,
    pub provenance: String,
    pub confidence: Option<f64>,
    pub source: Option<Value>,
    #[serde(default)]
    pub applicable: bool,
    #[serde(default)]
    pub conformance: String,
    #[serde(default)]
    pub actionable: bool,
    #[serde(default)]
    pub applicability: Option<Value>,
    #[serde(default)]
    pub primary_realization: Option<PrimaryRealizationProjection>,
    #[serde(default)]
    pub authoritative_inputs: Option<Value>,
    #[serde(default)]
    pub supporting_evidence: Vec<SupportingObservedEvidenceProjection>,
    #[serde(default)]
    pub realization_work_refs: Vec<RealizationWorkReferenceProjection>,
    #[serde(default)]
    pub lifecycle_decisions: Vec<PlanLifecycleDecisionProjection>,
    #[serde(default)]
    pub supersedes: Vec<String>,
    #[serde(default)]
    pub superseded_by: Vec<String>,
    #[serde(default)]
    pub mappings: Vec<PlanMappingProjection>,
    #[serde(default)]
    pub relationships: Vec<PlanRelationshipProjection>,
    #[serde(default)]
    pub child_ids: Vec<String>,
    #[serde(default)]
    pub findings: Vec<ReconciliationFinding>,
    #[serde(default)]
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlanNodeResult {
    pub revision: u64,
    pub data: PlanNodeProjection,
    #[serde(default)]
    pub next_page_token: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NodeProjection {
    pub id: String,
    pub kind: String,
    pub path: String,
    pub display_name: String,
    pub language: String,
    pub module: String,
    pub package: String,
    pub summary: String,
    pub responsibilities: Vec<String>,
    pub tags: Vec<String>,
    pub ai: Value,
    pub annotation_provenance: Value,
    pub facts: NodeFacts,
    pub dependencies: Vec<DependencyProjection>,
    pub reverse_dependencies: Vec<DependencyProjection>,
    pub parents: Vec<RelatedProjection>,
    pub children: Vec<RelatedProjection>,
    pub primary_parent_id: String,
    pub fan_in: usize,
    pub fan_out: usize,
    #[serde(default)]
    pub incoming_edges: usize,
    #[serde(default)]
    pub unique_dependent_nodes: usize,
    #[serde(default)]
    pub outgoing_edges: usize,
    #[serde(default)]
    pub unique_dependency_nodes: usize,
    pub rolled_up_fan_in: usize,
    pub rolled_up_fan_out: usize,
    pub total_dependencies: usize,
    pub total_reverse_dependencies: usize,
    pub total_parents: usize,
    pub total_children: usize,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source_file: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeFacts {
    pub loc: usize,
    pub is_test: bool,
    pub is_generated: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DependencyProjection {
    pub target_id: String,
    pub target_kind: String,
    pub target_path: String,
    pub target_display_name: String,
    pub kind: String,
    pub source: String,
    pub confidence: f64,
    #[serde(default)]
    pub references: Vec<RelationshipReference>,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub undiscriminated_count: usize,
    #[serde(default)]
    pub evidence: Vec<DependencyEvidence>,
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde skip predicates receive references.
const fn is_zero_usize(value: &usize) -> bool {
    *value == 0
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RelatedProjection {
    pub related_id: String,
    pub kind: String,
    pub path: String,
    pub source: String,
    pub confidence: f64,
    pub is_primary: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GraphProjection {
    pub nodes: Vec<GraphNodeProjection>,
    pub edges: Vec<GraphEdgeProjection>,
    pub containments: Vec<GraphContainmentProjection>,
    /// Selected IDs referenced by this page but owned by another node page.
    #[serde(default)]
    pub page_boundary_node_ids: Vec<String>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphNodeProjection {
    pub id: String,
    pub kind: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub language: String,
    pub primary_parent_id: Option<String>,
    /// `in_scope` identifies the selected query population; `boundary`
    /// identifies an endpoint retained only to resolve a relationship.
    #[serde(default)]
    pub scope_role: String,
    #[serde(default)]
    pub page_role: String,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GraphEdgeProjection {
    pub source_id: String,
    pub target_id: String,
    pub kind: String,
    pub confidence: f64,
    pub source: String,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GraphContainmentProjection {
    pub parent_id: String,
    pub child_id: String,
    pub is_primary: bool,
    pub confidence: f64,
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NodeResult {
    pub revision: u64,
    pub data: NodeProjection,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GraphResult {
    pub revision: u64,
    pub data: GraphProjection,
    #[serde(default)]
    pub result_witness: String,
    #[serde(default)]
    pub total_nodes: usize,
    #[serde(default)]
    pub total_edges: usize,
    #[serde(default)]
    pub total_containments: usize,
    #[serde(default)]
    pub returned_nodes: usize,
    #[serde(default)]
    pub returned_edges: usize,
    #[serde(default)]
    pub returned_containments: usize,
    /// Selected IDs referenced by this page but owned by another node page.
    #[serde(default)]
    pub boundary_node_ids: Vec<String>,
    #[serde(default)]
    pub next_page_token: Option<String>,
    #[serde(default)]
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ViewResult {
    pub revision: u64,
    pub data: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProgressEvent {
    pub token: String,
    pub message: Option<String>,
    pub current: Option<u64>,
    pub total: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<RequestId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvalidationEvent {
    pub session_id: String,
    pub revision: u64,
    pub reason: String,
}

pub type RevisionEvent = RevisionParams;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeEvent {
    pub session_id: String,
    pub revision: u64,
    #[serde(default)]
    pub changed_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnostic {
    pub severity: String,
    pub code: String,
    pub message: String,
    pub node_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticsEvent {
    pub session_id: String,
    pub revision: u64,
    pub diagnostics: Vec<Diagnostic>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefreshCompleteEvent {
    pub session_id: String,
    pub revision: u64,
    pub fresh: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreshnessChangedEvent {
    pub session_id: String,
    pub revision: u64,
    pub fresh: bool,
    pub freshness: String,
    #[serde(default)]
    pub report: FreshnessReport,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReconciliationFinding {
    pub id: String,
    pub state: String,
    pub category: String,
    #[serde(default)]
    pub intent_id: String,
    pub message: String,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub planned_ids: Vec<String>,
    #[serde(default)]
    pub observed_ids: Vec<String>,
    pub enforcement: Option<String>,
    #[serde(default)]
    pub evidence: Vec<Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReconciliationProjectionResult {
    pub revision: u64,
    pub status: String,
    pub intent_path: String,
    pub findings: Vec<ReconciliationFinding>,
    #[serde(default)]
    pub items: Vec<ViewItem>,
    pub truncated: bool,
    #[serde(default)]
    pub total_findings: usize,
    #[serde(default)]
    pub next_page_token: Option<String>,
    pub intent_scaffold_coverage: IntentScaffoldCoverageReport,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Page<T> {
    pub revision: u64,
    pub items: Vec<T>,
    pub next_page_token: Option<String>,
    pub truncated: bool,
}

pub type HierarchyResult = Page<HierarchyItem>;
pub type PlanHierarchyResult = Page<PlanHierarchyItem>;
pub type PathResult = ViewResult;
pub type SearchResult = Page<ViewItem>;
pub type FiltersResult = ViewResult;
pub type CyclesParams = ViewParams;
pub type CyclesResult = ViewResult;
pub type HotspotsParams = ViewParams;
pub type HotspotsResult = ViewResult;
pub type LayersParams = ViewParams;
pub type LayersResult = ViewResult;
pub type ImpactParams = AnalysisParams;
pub type ImpactResult = ImpactProjectionResult;
pub type ReconciliationParams = AnalysisParams;
pub type ReconciliationResult = ReconciliationProjectionResult;
pub type ProvenanceResult = Page<ViewItem>;

pub fn negotiate(client: VersionRange, server: VersionRange) -> Option<Version> {
    if client.min.major != client.max.major
        || server.min.major != server.max.major
        || client.min.major != server.min.major
    {
        return None;
    }
    let minor = client.max.minor.min(server.max.minor);
    (minor >= client.min.minor && minor >= server.min.minor).then_some(Version {
        major: client.min.major,
        minor,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CancelParams {
    pub id: RequestId,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevisionParams {
    pub session_id: String,
    pub revision: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Map;

    #[test]
    fn message_uses_json_rpc_shape() {
        let value = serde_json::to_value(Message {
            jsonrpc: "2.0".into(),
            id: Some(RequestId::Number(7)),
            method: Some(method::SHUTDOWN.into()),
            params: Some(Value::Object(Map::default())),
            result: None,
            error: None,
        })
        .unwrap();
        assert_eq!(value["jsonrpc"], "2.0");
        assert_eq!(value["id"], 7);
        assert!(value.get("result").is_none());
    }

    #[test]
    fn capabilities_default_for_additive_compatibility() {
        let value = serde_json::json!({"protocol_name": PROTOCOL_NAME, "supported_versions": SUPPORTED_VERSIONS,
            "client": {"name": "archv", "version": "test"}, "capabilities": {}});
        let init: InitializeParams = serde_json::from_value(value).unwrap();
        assert_eq!(init.capabilities, ClientCapabilities::default());
    }

    #[test]
    fn structural_operations_are_additive_bounded_and_round_trip() {
        let legacy: ServerCapabilities = serde_json::from_value(serde_json::json!({
            "pagination": true,
            "planned_architecture_v5": true
        }))
        .unwrap();
        assert!(legacy.structural_operations.is_empty());
        let legacy_wire = serde_json::to_value(&legacy).unwrap();
        assert!(legacy.structural_registry_version.is_empty());
        assert!(legacy_wire.get("structural_registry_version").is_none());
        assert!(legacy_wire.get("structural_operations").is_none());
        assert_eq!(legacy_wire["pagination"], true);
        assert!(legacy_wire.get("planned_architecture_v5").is_none());

        let capability = StructuralOperationCapability {
            operation_id: "structural.node".into(),
            application_service: "robot_read".into(),
            input_contract: "elements.structural-node-request/1.0".into(),
            output_contract: "elements.structural-node-response/1.0".into(),
            mutability: "read_only".into(),
            maximum_items: Some(1),
            maximum_bytes: Some(65_536),
            supports_continuation: false,
            freshness: "reported".into(),
            evidence: "optional".into(),
            canonical_transport: "session:structural.node".into(),
            aliases: vec![StructuralOperationAlias {
                name: "view/node".into(),
                hidden: true,
                deprecated: true,
            }],
        };
        let capabilities = ServerCapabilities {
            pagination: true,
            freshness: true,
            structural_registry_version: "elements.operation-registry/1.0".into(),
            structural_operations: vec![capability.clone()],
            ..ServerCapabilities::default()
        };
        let wire = serde_json::to_value(&capabilities).unwrap();
        assert_eq!(
            wire["structural_registry_version"],
            "elements.operation-registry/1.0"
        );
        assert_eq!(
            wire["structural_operations"][0],
            serde_json::json!({
                "operation_id": "structural.node",
                "application_service": "robot_read",
                "input_contract": "elements.structural-node-request/1.0",
                "output_contract": "elements.structural-node-response/1.0",
                "mutability": "read_only",
                "maximum_items": 1,
                "maximum_bytes": 65_536,
                "supports_continuation": false,
                "freshness": "reported",
                "evidence": "optional",
                "canonical_transport": "session:structural.node",
                "aliases": [{
                    "name": "view/node",
                    "hidden": true,
                    "deprecated": true
                }]
            })
        );
        let decoded: ServerCapabilities = serde_json::from_value(wire).unwrap();
        assert_eq!(decoded, capabilities);
        assert_eq!(decoded.structural_operations, [capability]);
    }

    #[test]
    fn native_assertion_query_contract_is_typed_and_repository_authority_is_optional() {
        let params: ArchitectureAssertionListParams = serde_json::from_value(serde_json::json!({
            "session_id": "session-1",
            "revision": 7,
            "filters": {
                "presentation_kind": [
                    "planned_constituent",
                    "planned_constraint",
                    "unplanned_constituent",
                    "level_skip_ellipsis"
                ],
                "relationship_constraint": [
                    "required",
                    "prohibited",
                    "unconstrained",
                    "not_applicable"
                ],
                "evidence_state": [
                    "confirmed_present",
                    "confirmed_absence",
                    "missing",
                    "indeterminate",
                    "ambiguous",
                    "stale",
                    "not_applicable",
                    "not_evaluated",
                    "superseded"
                ]
            },
            "page_size": 128
        }))
        .unwrap();
        assert!(params.authority.is_none());
        assert_eq!(params.filters.presentation_kind.len(), 4);
        assert_eq!(params.filters.relationship_constraint.len(), 4);
        assert_eq!(params.filters.evidence_state.len(), 9);

        let contract: Value =
            serde_json::from_str(include_str!("../../../protocol/viewer-session-v1.json")).unwrap();
        assert_eq!(
            contract["legacy"]["methods"][canonical_method::ARCHITECTURE_ASSERTION_LIST]["params"],
            "ArchitectureAssertionListParams"
        );
        assert_eq!(
            contract["legacy"]["methods"][canonical_method::ARCHITECTURE_ASSERTION_SHOW]["result"],
            "ArchitectureAssertionQueryResult"
        );
        assert_eq!(
            contract["schemas"]["ArchitectureAssertionQuery"][0],
            "schema_version:elements.architecture.assertion-query/1.0"
        );
        assert!(
            contract["schemas"]["ArchitectureAssertionProjection"]
                .as_array()
                .unwrap()
                .contains(&Value::String("total_children".into()))
        );
        assert!(
            contract["schemas"]["ArchitectureAssertionProjection"]
                .as_array()
                .unwrap()
                .contains(&Value::String("constituent_children".into()))
        );
        assert!(
            contract["schemas"]["ArchitectureAssertionProjection"]
                .as_array()
                .unwrap()
                .contains(&Value::String("constraint_children".into()))
        );
    }

    #[test]
    fn native_reconciliation_contract_is_typed_and_repository_authority_is_optional() {
        let params: ArchitectureReconciliationListParams =
            serde_json::from_value(serde_json::json!({
                "session_id": "session-1",
                "revision": 7,
                "filters": {
                    "revision_ids": ["reconciliation-revision:system:1"],
                    "planned_assertion_revision_ids": ["assertion:system:1"],
                    "aspects": ["aggregate"],
                    "states": ["violated"]
                },
                "page_size": 16
            }))
            .unwrap();
        assert!(params.authority.is_none());
        assert_eq!(
            params.filters.revision_ids,
            ["reconciliation-revision:system:1"]
        );
        assert_eq!(params.filters.aspects, [ReconciliationAspect::Aggregate]);
        assert_eq!(params.filters.states, [ReconciliationState::Violated]);

        let contract: Value =
            serde_json::from_str(include_str!("../../../protocol/viewer-session-v1.json")).unwrap();
        assert_eq!(
            contract["legacy"]["methods"][canonical_method::ARCHITECTURE_RECONCILIATION_LIST]["params"],
            "ArchitectureReconciliationListParams"
        );
        assert_eq!(
            contract["legacy"]["methods"][canonical_method::ARCHITECTURE_RECONCILIATION_LIST]["result"],
            "ArchitectureReconciliationListResult"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)] // One contract test audits the full language-neutral surface.
    fn rust_bindings_match_language_neutral_contract() {
        let contract: Value =
            serde_json::from_str(include_str!("../../../protocol/viewer-session-v1.json")).unwrap();
        assert_eq!(contract["protocol_name"], PROTOCOL_NAME);
        assert_eq!(
            contract["supported_versions"],
            serde_json::json!(SUPPORTED_VERSIONS)
        );
        assert_eq!(contract["transport"]["max_frame_bytes"], MAX_FRAME_BYTES);
        let methods = [
            method::INITIALIZE,
            method::OPEN,
            method::HIERARCHY,
            method::NODE,
            method::ELEMENT_CHANGE,
            method::GRAPH,
            method::GRAPH_PATH,
            method::SEARCH,
            method::FILTERS,
            method::CYCLES,
            method::HOTSPOTS,
            method::LAYERS,
            method::REFRESH,
            method::IMPACT,
            method::PROVENANCE,
            method::CANCEL,
            method::SHUTDOWN,
            method::EXIT,
            canonical_method::ARCHITECTURE_RECONCILE,
            canonical_method::CHANGE_INSPECT,
            canonical_method::STRUCTURAL_CYCLES,
            canonical_method::STRUCTURAL_GRAPH,
            canonical_method::STRUCTURAL_IMPACT,
            canonical_method::STRUCTURAL_CURRENT,
            canonical_method::STRUCTURAL_LAYERS,
            canonical_method::STRUCTURAL_NODE,
            canonical_method::STRUCTURAL_SCAFFOLD_REFRESH,
            canonical_method::STRUCTURAL_SEARCH,
            canonical_method::STRUCTURAL_SUMMARY,
        ];
        for method in methods {
            assert!(
                contract["methods"].get(method).is_some(),
                "missing {method}"
            );
        }
        assert_eq!(
            contract["methods"][method::HIERARCHY]["result"],
            "Page<HierarchyItem>"
        );
        assert_eq!(contract["methods"][method::NODE]["result"], "NodeResult");
        assert_eq!(
            contract["legacy"]["methods"][method::PLAN_HIERARCHY]["result"],
            "Page<PlanHierarchyItem>"
        );
        assert_eq!(
            contract["legacy"]["methods"][method::PLAN_NODE]["result"],
            "PlanNodeResult"
        );
        assert_eq!(
            contract["legacy"]["capability_contracts"]["planned_architecture_v5"]["since_version"],
            serde_json::json!({"major": 1, "minor": 1})
        );
        assert_eq!(
            contract["legacy"]["capability_contracts"]["planned_architecture_v5"]["when_unavailable"],
            "legacy_result"
        );
        let capability = "element_change_history";
        let gated_method = method::ELEMENT_CHANGE;
        assert_eq!(
            contract["capability_contracts"][capability]["since_version"],
            serde_json::json!({"major": 1, "minor": 1})
        );
        assert_eq!(
            contract["capability_contracts"][capability]["methods"],
            serde_json::json!([gated_method])
        );
        assert_eq!(
            contract["capability_contracts"][capability]["when_unavailable"],
            "method_not_found:unsupported_protocol_method"
        );
        assert!(
            contract["schemas"]["PlanMappingProjection"]
                .as_array()
                .unwrap()
                .contains(&serde_json::json!("status"))
        );
        assert_eq!(contract["methods"][method::GRAPH]["result"], "GraphResult");
        for field in [
            "result_witness",
            "total_edges",
            "total_containments",
            "returned_nodes",
            "returned_edges",
            "returned_containments",
            "boundary_node_ids",
        ] {
            assert!(
                contract["schemas"]["GraphResult"]
                    .as_array()
                    .unwrap()
                    .contains(&serde_json::json!(field)),
                "missing graph field {field}"
            );
        }
        assert!(
            contract["schemas"]["GraphProjection"]
                .as_array()
                .unwrap()
                .contains(&serde_json::json!("page_boundary_node_ids"))
        );
        assert_eq!(
            contract["legacy"]["capability_contracts"]["v6_workflows"]["since_version"],
            serde_json::json!({"major": 1, "minor": 2})
        );
        assert_eq!(
            contract["legacy"]["capability_contracts"]["v6_workflows"]["methods"],
            serde_json::json!([method::V6_EXPLAIN_VIOLATION])
        );
    }

    #[test]
    fn v12_negotiation_ignores_every_retired_capability_field() {
        assert_eq!(
            negotiate(
                VersionRange {
                    min: Version { major: 1, minor: 0 },
                    max: Version { major: 1, minor: 2 },
                },
                SUPPORTED_VERSIONS
            ),
            Some(Version { major: 1, minor: 2 })
        );
        let legacy: ServerCapabilities = serde_json::from_value(serde_json::json!({
            "planned_architecture": true,
            "planned_architecture_v5": true,
            "plan_migration_audit": true,
            "native_v6_records": true,
            "workflows_v6": {"reconcile": true}
        }))
        .unwrap();
        let current_wire = serde_json::to_value(legacy).unwrap();
        for retired in [
            "planned_architecture",
            "planned_architecture_v5",
            "plan_migration_audit",
            "native_v6_records",
            "workflows_v6",
        ] {
            assert!(current_wire.get(retired).is_none(), "serialized {retired}");
        }

        let params: V6WorkflowParams = serde_json::from_value(serde_json::json!({
            "session_id": "session-1",
            "revision": 3,
            "request": {
                "schema_version": "elements.workflow/2.0",
                "operation": "reconcile"
            },
            "v6_records": [],
            "change_records": []
        }))
        .unwrap();
        assert_eq!(params.session_id, "session-1");
        assert_eq!(params.request["operation"], "reconcile");
        assert_eq!(params.v6_records, Some(Vec::new()));
        assert_eq!(params.change_records, Some(Vec::new()));

        let repository_backed: V6WorkflowParams = serde_json::from_value(serde_json::json!({
            "session_id": "session-1",
            "request": {
                "schema_version": "elements.workflow/2.0",
                "operation": "reconcile"
            }
        }))
        .unwrap();
        assert!(repository_backed.v6_records.is_none());
        assert!(repository_backed.change_records.is_none());

        let contract: Value =
            serde_json::from_str(include_str!("../../../protocol/viewer-session-v1.json")).unwrap();
        assert!(
            contract["schemas"]["WorkflowAuthority"]
                .as_array()
                .unwrap()
                .contains(&serde_json::json!("causal_metadata_record_families"))
        );
    }

    #[test]
    fn hierarchy_params_preserve_view_filters_and_optional_parent() {
        let params: HierarchyParams = serde_json::from_value(serde_json::json!({
            "session_id": "session-1",
            "revision": 9,
            "scope": "production",
            "parent_id": "module:crate",
            "page_token": "opaque",
            "page_size": 25
        }))
        .unwrap();
        assert_eq!(params.view.session_id, "session-1");
        assert_eq!(params.view.revision, 9);
        assert_eq!(params.view.scope, "production");
        assert_eq!(params.parent_id.as_deref(), Some("module:crate"));
        assert_eq!(params.view.page.page_token.as_deref(), Some("opaque"));
        assert_eq!(params.view.page.page_size, Some(25));
    }

    #[test]
    #[allow(clippy::too_many_lines)] // One additive golden fixture covers all negotiated protocol generations.
    fn golden_messages_accept_unknown_optional_fields() {
        let fixture = include_str!("../../../protocol/fixtures/viewer-session-v1.jsonl");
        let messages: Vec<Message> = fixture
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(messages.len(), 20);
        let init: InitializeParams =
            serde_json::from_value(messages[0].params.clone().unwrap()).unwrap();
        assert_eq!(negotiate(init.supported_versions, SUPPORTED_VERSIONS), None);
        assert_eq!(
            messages[2].error.as_ref().unwrap().code,
            error_code::INCOMPATIBLE_PROTOCOL
        );
        let v11: InitializeResult =
            serde_json::from_value(messages[1].result.clone().unwrap()).unwrap();
        assert_eq!(v11.negotiated_version, Version { major: 1, minor: 1 });
        assert!(v11.capabilities.element_change_history);
        for retired in [
            "planned_architecture",
            "planned_architecture_v5",
            "plan_migration_audit",
        ] {
            assert!(
                messages[1].result.as_ref().unwrap()["capabilities"]
                    .get(retired)
                    .is_none(),
                "fixture advertised {retired}"
            );
        }
        let event: RefreshCompleteEvent =
            serde_json::from_value(messages[3].params.clone().unwrap()).unwrap();
        assert!(event.fresh);
        assert_eq!(event.revision, 8);
        let node: NodeResult = serde_json::from_value(messages[4].result.clone().unwrap()).unwrap();
        assert_eq!(node.data.id, "node");
        let graph: GraphResult =
            serde_json::from_value(messages[5].result.clone().unwrap()).unwrap();
        assert_eq!(graph.data.nodes.len(), 1);
        assert_eq!(
            serde_json::to_value(&graph).unwrap(),
            messages[5].result.clone().unwrap()
        );
        let freshness: FreshnessChangedEvent =
            serde_json::from_value(messages[6].params.clone().unwrap()).unwrap();
        assert!(!freshness.report.current);
        assert!(freshness.report.applicable);
        assert_eq!(
            freshness.report.artifacts[0].reasons[0].code,
            "source_newer"
        );
        let plan_params: PlanHierarchyParams =
            serde_json::from_value(messages[7].params.clone().unwrap()).unwrap();
        assert_eq!(plan_params.lifecycle, ["accepted"]);
        let plan: PlanHierarchyResult =
            serde_json::from_value(messages[8].result.clone().unwrap()).unwrap();
        assert_eq!(plan.items[0].id, "plan:auth");
        assert_eq!(plan.items[0].conformance, "underspecified");
        assert!(!plan.items[0].actionable);

        let legacy_init: InitializeParams =
            serde_json::from_value(messages[12].params.clone().unwrap()).unwrap();
        assert_eq!(
            negotiate(legacy_init.supported_versions, SUPPORTED_VERSIONS),
            None
        );
        let legacy: InitializeResult =
            serde_json::from_value(messages[13].result.clone().unwrap()).unwrap();
        assert_eq!(legacy.negotiated_version, Version { major: 1, minor: 0 });
        assert!(!legacy.capabilities.element_change_history);
        for retired in [
            "planned_architecture",
            "planned_architecture_v5",
            "plan_migration_audit",
        ] {
            assert!(
                messages[13].result.as_ref().unwrap()["capabilities"]
                    .get(retired)
                    .is_none(),
                "legacy fixture advertised {retired}"
            );
        }
        for message in &messages[14..16] {
            let error = message.error.as_ref().unwrap();
            assert_eq!(error.code, error_code::METHOD_NOT_FOUND);
            assert_eq!(
                error.data.as_ref().unwrap().kind,
                "unsupported_protocol_method"
            );
        }

        let directory_node: NodeResult =
            serde_json::from_value(messages[16].result.clone().unwrap()).unwrap();
        assert_eq!(directory_node.data.kind, "directory");
        assert_eq!(directory_node.data.path, "src/ui");
        assert!(directory_node.data.language.is_empty());
        assert_eq!(directory_node.data.primary_parent_id, "el:directory-src");
        assert_eq!(directory_node.data.total_parents, 1);
        assert_eq!(directory_node.data.total_children, 3);
        assert_eq!(
            directory_node
                .data
                .children
                .iter()
                .map(|child| child.kind.as_str())
                .collect::<Vec<_>>(),
            ["directory", "package", "file"]
        );

        let directory_hierarchy: HierarchyResult =
            serde_json::from_value(messages[17].result.clone().unwrap()).unwrap();
        assert_eq!(directory_hierarchy.items.len(), 1);
        assert_eq!(directory_hierarchy.items[0].kind, "directory");
        assert_eq!(directory_hierarchy.items[0].path, "src");
        assert_eq!(directory_hierarchy.items[0].total_children, 1);
        assert_eq!(directory_hierarchy.items[0].children.len(), 1);
        assert_eq!(directory_hierarchy.items[0].children[0].kind, "directory");
        assert_eq!(directory_hierarchy.items[0].children[0].total_children, 3);
        assert!(directory_hierarchy.items[0].children[0].children_truncated);

        let directory_search: SearchProjectionResult =
            serde_json::from_value(messages[18].result.clone().unwrap()).unwrap();
        assert_eq!(directory_search.data.results.len(), 1);
        assert_eq!(directory_search.data.results[0].kind, "directory");
        assert_eq!(directory_search.data.results[0].path, "src/ui");
        assert_eq!(
            directory_search.data.results[0].primary_parent_id,
            "el:directory-src"
        );

        let directory_graph: GraphResult =
            serde_json::from_value(messages[19].result.clone().unwrap()).unwrap();
        assert_eq!(directory_graph.total_nodes, 5);
        assert_eq!(directory_graph.data.nodes.len(), 5);
        assert_eq!(directory_graph.data.containments.len(), 4);
        for (id, kind) in [
            ("el:directory-src", "directory"),
            ("el:directory-src-ui", "directory"),
            ("el:directory-src-ui-internal", "directory"),
            ("el:package-src-ui", "package"),
            ("el:file-src-ui-core-go", "file"),
        ] {
            assert!(
                directory_graph
                    .data
                    .nodes
                    .iter()
                    .any(|node| node.id == id && node.kind == kind)
            );
        }
        for (parent, child) in [
            ("el:directory-src", "el:directory-src-ui"),
            ("el:directory-src-ui", "el:directory-src-ui-internal"),
            ("el:directory-src-ui", "el:package-src-ui"),
            ("el:directory-src-ui", "el:file-src-ui-core-go"),
        ] {
            assert!(directory_graph.data.containments.iter().any(|containment| {
                containment.parent_id == parent
                    && containment.child_id == child
                    && containment.is_primary
                    && containment.source == "deterministic"
            }));
        }
    }

    #[test]
    fn typed_node_and_graph_projections_match_server_shapes() {
        let node: NodeResult = serde_json::from_value(serde_json::json!({"revision":3,"data":{"id":"n","kind":"file","path":"a.rs","display_name":"a.rs","language":"rust","module":"","package":"p","summary":"","responsibilities":[],"tags":[],"ai":{},"annotation_provenance":{},"facts":{"loc":2,"is_test":false,"is_generated":false},"dependencies":[],"reverse_dependencies":[],"parents":[],"children":[],"primary_parent_id":"p","fan_in":1,"fan_out":2,"rolled_up_fan_in":1,"rolled_up_fan_out":2,"total_dependencies":0,"total_reverse_dependencies":0,"total_parents":1,"total_children":0}})).unwrap();
        assert_eq!(node.data.facts.loc, 2);
        let graph: GraphResult = serde_json::from_value(serde_json::json!({"revision":3,"data":{"nodes":[{"id":"n","kind":"file","path":"a.rs","language":"rust","primary_parent_id":null}],"edges":[{"source_id":"n","target_id":"d","kind":"direct_import","confidence":1,"source":"deterministic"}],"containments":[]}})).unwrap();
        assert_eq!(graph.data.edges[0].target_id, "d");
    }

    #[test]
    #[allow(clippy::too_many_lines)] // One typed fixture covers retained legacy payloads.
    fn retired_planned_capability_is_tolerated_while_legacy_payloads_remain_typed() {
        let capabilities: ServerCapabilities = serde_json::from_value(serde_json::json!({
            "pagination": true,
            "planned_architecture": true
        }))
        .unwrap();
        assert!(
            serde_json::to_value(&capabilities)
                .unwrap()
                .get("planned_architecture")
                .is_none()
        );
        assert!(!capabilities.reconciliation);

        let params: PlanNodeParams = serde_json::from_value(serde_json::json!({
            "session_id": "s1",
            "id": "plan:auth",
            "branch": "main",
            "page_size": 20
        }))
        .unwrap();
        assert_eq!(params.id, "plan:auth");
        assert_eq!(params.branch, "main");
        assert_eq!(params.page.page_size, Some(20));

        let hierarchy: PlanHierarchyParams = serde_json::from_value(serde_json::json!({
            "session_id": "s1",
            "actionable_only": true
        }))
        .unwrap();
        assert!(hierarchy.actionable_only);

        let legacy_finding: ReconciliationFinding = serde_json::from_value(serde_json::json!({
            "id": "recon:1",
            "state": "satisfied",
            "category": "relationship",
            "message": "observed",
            "enforcement": null,
            "evidence": []
        }))
        .unwrap();
        assert!(legacy_finding.reason.is_empty());
        assert!(legacy_finding.planned_ids.is_empty());
        assert!(legacy_finding.observed_ids.is_empty());

        let detailed = ReconciliationFinding {
            reason: "partial_match".into(),
            planned_ids: vec!["plan:auth".into()],
            observed_ids: vec!["file:auth".into()],
            ..legacy_finding
        };
        let wire = serde_json::to_value(detailed).unwrap();
        assert_eq!(wire["reason"], "partial_match");
        assert_eq!(wire["planned_ids"][0], "plan:auth");

        let v5: PlanNodeResult = serde_json::from_value(serde_json::json!({
            "revision": 9,
            "data": {
                "schema_version": "elements.intent/3.0",
                "id": "plan:api",
                "name": "API",
                "plan_kind": "concrete",
                "specificity": "package",
                "lifecycle": "accepted",
                "realization": "expected",
                "current_revision": {
                    "id": "plan-revision:api:2",
                    "revision": 2,
                    "content_witness": "sha256:plan"
                },
                "revision_count": 2,
                "availability": "available",
                "parent_id": null,
                "description": "",
                "provenance": "declared",
                "confidence": null,
                "source": null,
                "applicable": true,
                "conformance": "gap",
                "actionable": true,
                "applicability": {"state": "applicable"},
                "primary_realization": {
                    "declaration": {"mechanism": "element_id", "element_id": "el:api"},
                    "binding_revision_id": "binding:api:2",
                    "status": "overlap",
                    "candidate_ids": ["el:api"],
                    "overlap_plan_ids": ["plan:legacy-api"],
                    "freshness": "current",
                    "applicability": "applicable",
                    "reasons": ["primary overlap"]
                },
                "supporting_evidence": [],
                "realization_work_refs": [{
                    "bead_ref": {
                        "reference_version": "4.0",
                        "provider": "beads",
                        "record_kind": "issue",
                        "native_id": "work:api"
                    },
                    "role": "realize",
                    "provenance": "declared",
                    "recorded_at": "2026-07-23T00:00:00Z"
                }],
                "lifecycle_decisions": [],
                "supersedes": [],
                "superseded_by": [],
                "mappings": [],
                "relationships": [],
                "child_ids": [],
                "findings": [],
                "truncated": false
            }
        }))
        .unwrap();
        assert_eq!(v5.data.schema_version, "elements.intent/3.0");
        assert_eq!(v5.data.current_revision.unwrap().revision, 2);
        let primary = v5.data.primary_realization.unwrap();
        assert_eq!(primary.status, "overlap");
        assert_eq!(primary.overlap_plan_ids, ["plan:legacy-api"]);
        assert_eq!(
            v5.data.realization_work_refs[0].bead_ref.reference_version,
            "4.0"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)] // One fixture covers both additive 1.1 result contracts.
    fn v11_change_history_and_migration_audit_bindings_preserve_exact_identity() {
        let change_params: ElementChangeParams = serde_json::from_value(serde_json::json!({
                "session_id": "session-1",
                "revision": 4,
                "id": "change:api",
                "project_id": "project:test",
                "change_ledger": ".elements/custom.changes.jsonl"
        }))
        .unwrap();
        assert_eq!(change_params.id, "change:api");
        assert_eq!(change_params.project_id, "project:test");
        assert_eq!(
            change_params.change_ledger.as_deref(),
            Some(".elements/custom.changes.jsonl")
        );

        let change: ElementChangeResult = serde_json::from_value(serde_json::json!({
            "revision": 4,
            "source_path": "/repo/.elements/elements.changes.jsonl",
            "source_content_witness": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "data": {
                "schema_version": "elements.change/2.0",
                "id": "change:api",
                "revision": 1,
                "action": "modify",
                "reason": "Implement API plan",
                "provenance": "managed",
                "producer": "agent:test",
                "recorded_at": "2026-07-23T00:00:00Z",
                "outcome": "completed",
                "content_witness": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "availability": "available",
                "applicability": "applicable",
                "applicability_context": {
                    "status": "applicable",
                    "project_id": "project:test"
                },
                "original_record": {"change_id": "change:api"},
                "effective_record": {"change_id": "change:api"},
                "anchors": [{
                    "observed_element_id": "file:api",
                    "observed_state_witness": "sha256:observed",
                    "planned_element_id": "plan:api",
                    "planned_element_revision_id": "plan-revision:api:2",
                    "realization_binding_revision_id": "binding:api:2"
                }],
                "bead_refs": [{
                    "reference_version": "4.0",
                    "provider": "beads",
                    "record_kind": "issue",
                    "native_id": "work:api"
                }],
                "bead_refs_semantics": "causal_change_metadata_only",
                "amendment_ids": [],
                "superseded_by": []
            },
            "history_records": [
                {"record_type": "element_change", "change_id": "change:api"}
            ],
            "total_history_records": 1,
            "next_page_token": null,
            "truncated": false
        }))
        .unwrap();
        assert_eq!(change.data.anchors[0].planned_element_id, "plan:api");
        assert_eq!(change.data.bead_refs[0].reference_version, "4.0");
        assert_eq!(
            change.data.bead_refs_semantics,
            "causal_change_metadata_only"
        );
        assert_eq!(change.total_history_records, 1);

        let audit: PlanMigrationAuditResult = serde_json::from_value(serde_json::json!({
            "revision": 4,
            "schema_version": "elements.intent-migration-audit/2.0",
            "system_spec_version": "5.0",
            "read_only": true,
            "source_path": "/repo/.elements/elements.intent.jsonl",
            "source_schema_versions": ["elements.intent/2.0"],
            "planned_record_count": 1,
            "counts": {
                "concrete_one_to_one_candidate": 1,
                "missing_candidate": 0,
                "multi_match_needing_decomposition": 0,
                "overlap_needing_resolution": 0,
                "unmapped_conceptual_record": 0,
                "explicit_lifecycle_decision_needed": 0,
                "composed_compatible": 0
            },
            "items": [{
                "plan_id": "plan:api",
                "source_schema_version": "elements.intent/2.0",
                "project_id": "project:test",
                "migration": {
                    "source_record_digest": "sha256:source"
                },
                "name": "API",
                "lifecycle": "accepted",
                "specificity": "file",
                "category": "concrete_one_to_one_candidate",
                "disposition": "concrete_one_to_one_candidate",
                "reasons": ["exactly one observed candidate resolves from required legacy mappings"],
                "requires_human_review": false,
                "required_mapping_ids": ["primary"],
                "observed_ids": ["file:api"],
                "overlap_plan_ids": [],
                "conflicting_plan_ids": []
            }],
            "next_page_token": null,
            "truncated": false
        }))
        .unwrap();
        assert!(audit.read_only);
        assert_eq!(audit.items[0].plan_id, "plan:api");
        assert_eq!(
            audit.items[0].migration.as_ref().unwrap()["source_record_digest"],
            "sha256:source"
        );
        assert_eq!(audit.items[0].disposition, "concrete_one_to_one_candidate");
        assert!(!audit.items[0].requires_human_review);
        assert_eq!(audit.items[0].reasons.len(), 1);
    }
}
