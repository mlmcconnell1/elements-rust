//! Language bindings for viewer session protocol version 1.

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const PROTOCOL_NAME: &str = "elements-viewer-session";
pub const PROTOCOL_MAJOR: u32 = 1;
pub const PROTOCOL_MINOR: u32 = 0;
pub const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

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
    pub const GRAPH: &str = "view/graph";
    pub const GRAPH_PATH: &str = "view/graphPath";
    pub const SEARCH: &str = "view/search";
    pub const FILTERS: &str = "view/filters";
    pub const CYCLES: &str = "analysis/cycles";
    pub const HOTSPOTS: &str = "analysis/hotspots";
    pub const LAYERS: &str = "analysis/layers";
    pub const REFRESH: &str = "session/refresh";
    pub const IMPACT: &str = "analysis/impact";
    pub const POLICY: &str = "analysis/policyViolations";
    pub const RECONCILE: &str = "analysis/reconcile";
    pub const PROVENANCE: &str = "view/provenance";
    pub const CANCEL: &str = "$/cancelRequest";
    pub const SHUTDOWN: &str = "shutdown";
    pub const EXIT: &str = "exit";
}

pub mod event {
    pub const INITIALIZATION_PROGRESS: &str = "session/initializationProgress";
    pub const PROGRESS: &str = "$/progress";
    pub const MODEL_CHANGED: &str = "session/modelChanged";
    pub const FRESHNESS_CHANGED: &str = "session/freshnessChanged";
    pub const DIAGNOSTICS: &str = "session/diagnostics";
    pub const RECONCILIATION_CHANGED: &str = "session/reconciliationChanged";
    pub const POLICY_CHANGED: &str = "session/policyChanged";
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
    min: Version { major: 1, minor: 0 },
    max: Version { major: 1, minor: 0 },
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
    pub policy: bool,
    #[serde(default)]
    pub reconciliation: bool,
    #[serde(default)]
    pub progressive_hierarchy: bool,
    #[serde(default)]
    pub planned_architecture: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenParams {
    pub input: String,
    #[serde(default)]
    pub annotations: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenResult {
    pub session_id: String,
    pub revision: u64,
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
    /// When absent, return hierarchy roots. When present, return only this
    /// element's direct structural children.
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
    pub specificity: String,
    pub lifecycle: String,
    pub realization: String,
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
    pub specificity: String,
    pub lifecycle: String,
    pub realization: String,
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
    pub total_nodes: usize,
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
pub type PolicyViolationsParams = AnalysisParams;
pub type PolicyViolationsResult = ReconciliationProjectionResult;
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
            method::PLAN_HIERARCHY,
            method::PLAN_NODE,
            method::GRAPH,
            method::GRAPH_PATH,
            method::SEARCH,
            method::FILTERS,
            method::CYCLES,
            method::HOTSPOTS,
            method::LAYERS,
            method::REFRESH,
            method::IMPACT,
            method::POLICY,
            method::RECONCILE,
            method::PROVENANCE,
            method::CANCEL,
            method::SHUTDOWN,
            method::EXIT,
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
            contract["methods"][method::PLAN_HIERARCHY]["result"],
            "Page<PlanHierarchyItem>"
        );
        assert_eq!(
            contract["methods"][method::PLAN_NODE]["result"],
            "PlanNodeResult"
        );
        assert!(
            contract["schemas"]["PlanMappingProjection"]
                .as_array()
                .unwrap()
                .contains(&serde_json::json!("status"))
        );
        assert_eq!(contract["methods"][method::GRAPH]["result"], "GraphResult");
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
    fn golden_messages_accept_unknown_optional_fields() {
        let fixture = include_str!("../../../protocol/fixtures/viewer-session-v1.jsonl");
        let messages: Vec<Message> = fixture
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(messages.len(), 9);
        let init: InitializeParams =
            serde_json::from_value(messages[0].params.clone().unwrap()).unwrap();
        assert_eq!(
            negotiate(init.supported_versions, SUPPORTED_VERSIONS),
            Some(Version { major: 1, minor: 0 })
        );
        assert_eq!(
            messages[2].error.as_ref().unwrap().code,
            error_code::INCOMPATIBLE_PROTOCOL
        );
        let event: RefreshCompleteEvent =
            serde_json::from_value(messages[3].params.clone().unwrap()).unwrap();
        assert!(event.fresh);
        assert_eq!(event.revision, 8);
        let node: NodeResult = serde_json::from_value(messages[4].result.clone().unwrap()).unwrap();
        assert_eq!(node.data.id, "node");
        let graph: GraphResult =
            serde_json::from_value(messages[5].result.clone().unwrap()).unwrap();
        assert_eq!(graph.data.nodes.len(), 1);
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
    }

    #[test]
    fn typed_node_and_graph_projections_match_server_shapes() {
        let node: NodeResult = serde_json::from_value(serde_json::json!({"revision":3,"data":{"id":"n","kind":"file","path":"a.rs","display_name":"a.rs","language":"rust","module":"","package":"p","summary":"","responsibilities":[],"tags":[],"ai":{},"annotation_provenance":{},"facts":{"loc":2,"is_test":false,"is_generated":false},"dependencies":[],"reverse_dependencies":[],"parents":[],"children":[],"primary_parent_id":"p","fan_in":1,"fan_out":2,"rolled_up_fan_in":1,"rolled_up_fan_out":2,"total_dependencies":0,"total_reverse_dependencies":0,"total_parents":1,"total_children":0}})).unwrap();
        assert_eq!(node.data.facts.loc, 2);
        let graph: GraphResult = serde_json::from_value(serde_json::json!({"revision":3,"data":{"nodes":[{"id":"n","kind":"file","path":"a.rs","language":"rust","primary_parent_id":null}],"edges":[{"source_id":"n","target_id":"d","kind":"direct_import","confidence":1,"source":"deterministic"}],"containments":[]}})).unwrap();
        assert_eq!(graph.data.edges[0].target_id, "d");
    }

    #[test]
    fn planned_architecture_contract_is_additive_and_typed() {
        let capabilities: ServerCapabilities = serde_json::from_value(serde_json::json!({
            "pagination": true,
            "planned_architecture": true
        }))
        .unwrap();
        assert!(capabilities.planned_architecture);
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
    }
}
