//! Minimal transport-independent structural provider contract for Rosetta.
//!
//! Rosetta may compose these Elements-owned facts with Goals and Beads, but it
//! must not recreate structural selection, traversal, reconciliation, or
//! provenance semantics. Caller task prose is accepted only as ignored metadata.

use std::{collections::BTreeSet, fs};

use elements_schema::{
    ApplicabilityContext, ElementChangeLedgerRecord, RetainedCheckpointQueryRequest, V6Record,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{
    DatasetContext, ErrorKind, MachineError,
    freshness::{StructuralFreshnessCode, StructuralFreshnessState},
    operation_registry::{self, MAX_PAGE_ITEMS, OperationBounds, OperationId, Transport},
    retained_reconciliation_checkpoint_query,
    robot_graph::{self, GraphFilter},
    robot_impact::{ChangeMode, ChangeSource, GitChangeSource, ImpactService},
    robot_read::{self, RobotFilter},
    structural_output::{
        StructuralProjectionRequest, StructuralResponseEnvelope,
        project_structural_query_at_snapshot, project_structural_result,
    },
    workflow_v6::{self, V6ArchitectureEvaluator, WorkflowDataset, WorkflowItem, WorkflowRequest},
    working_intent_workflow,
};

pub const ROSETTA_PROVIDER_CONTRACT_VERSION: &str = "elements.rosetta-structural-provider/1.0";
pub const ROSETTA_PROVIDER_ID: &str = "elements";
pub const COORDINATED_ROSETTA_FOLLOW_UP: &str = concat!(
    "Rosetta must add a version-negotiated consumer fixture for ",
    "elements.rosetta-structural-provider/1.0 before any incompatible Elements provider change"
);
pub const MAX_GRAPH_DEPTH: usize = 8;
pub const MAX_IMPACT_DEPTH: usize = 16;

const SUPPORTED_OPERATIONS: &[OperationId] = &[
    OperationId::ArchitectureAssertionList,
    OperationId::ArchitectureIntentView,
    OperationId::ArchitectureCorrespondenceResolve,
    OperationId::ArchitectureCorrespondenceResolveBatch,
    OperationId::ArchitectureReconcile,
    OperationId::ArchitectureExplain,
    OperationId::ArchitectureReconciliationCheckpointList,
    OperationId::ArchitectureReconciliationList,
    OperationId::ChangeInspect,
    OperationId::StructuralFreshness,
    OperationId::StructuralGraph,
    OperationId::StructuralImpact,
    OperationId::StructuralCurrent,
    OperationId::StructuralNode,
];

/// Explicit ownership boundary retained in discovery and every provider result.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RosettaAuthorityBoundary {
    pub provider: &'static str,
    pub authoritative_for: Vec<&'static str>,
    pub not_authoritative_for: Vec<&'static str>,
    pub task_metadata_policy: &'static str,
}

impl Default for RosettaAuthorityBoundary {
    fn default() -> Self {
        Self {
            provider: ROSETTA_PROVIDER_ID,
            authoritative_for: vec![
                "observed_repository_structure",
                "accepted_architecture_assertions",
                "architecture_reconciliation_findings",
                "retained_reconciliation_checkpoint_history",
                "exact_historical_reconciliation_explanations",
                "element_change_provenance",
            ],
            not_authoritative_for: vec![
                "goals_intent_or_fulfillment",
                "beads_work_state_or_dependencies",
                "rosetta_cross_provider_orientation",
                "task_relevance_or_priority",
            ],
            task_metadata_policy: "ignored_non_authoritative_metadata",
        }
    }
}

/// Runtime or negotiation state that never relies on human-readable prose.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RosettaProviderState {
    Current,
    Stale,
    Unknown,
    Missing,
    Unsupported,
    Incompatible,
}

/// Stable explanation and recovery direction for a degraded result.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RosettaDegradation {
    pub code: String,
    pub message: String,
    pub recoverable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolution: Option<String>,
}

/// Canonical registry facts needed by a Rosetta adapter.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RosettaOperationCapability {
    pub operation_id: &'static str,
    pub input_contract: &'static str,
    pub output_contract: &'static str,
    pub application_service: &'static str,
    pub bounds: OperationBounds,
    pub read_only: bool,
}

/// Strict capability negotiation request suitable for compatibility fixtures.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RosettaNegotiationRequest {
    pub contract_version: String,
    #[serde(default)]
    pub requested_operations: Vec<String>,
}

/// Deterministic version negotiation without touching provider state.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RosettaNegotiationResponse {
    pub contract_version: &'static str,
    pub state: RosettaProviderState,
    pub authority: RosettaAuthorityBoundary,
    pub operations: Vec<RosettaOperationCapability>,
    pub unsupported_operations: Vec<String>,
    pub coordinated_consumer_follow_up: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub degradation: Option<RosettaDegradation>,
}

/// Negotiate the minimal provider version and canonical operation subset.
#[must_use]
pub fn negotiate(request: &RosettaNegotiationRequest) -> RosettaNegotiationResponse {
    let authority = RosettaAuthorityBoundary::default();
    if request.contract_version != ROSETTA_PROVIDER_CONTRACT_VERSION {
        return RosettaNegotiationResponse {
            contract_version: ROSETTA_PROVIDER_CONTRACT_VERSION,
            state: RosettaProviderState::Incompatible,
            authority,
            operations: capabilities(),
            unsupported_operations: Vec::new(),
            coordinated_consumer_follow_up: COORDINATED_ROSETTA_FOLLOW_UP,
            degradation: Some(RosettaDegradation {
                code: "provider_contract_incompatible".into(),
                message: format!(
                    "requested provider contract {:?} is incompatible",
                    request.contract_version
                ),
                recoverable: true,
                resolution: Some(format!("negotiate {ROSETTA_PROVIDER_CONTRACT_VERSION}")),
            }),
        };
    }
    let supported = capabilities();
    let mut unsupported_operations = request
        .requested_operations
        .iter()
        .filter(|requested| {
            !supported
                .iter()
                .any(|capability| capability.operation_id == requested.as_str())
        })
        .cloned()
        .collect::<Vec<_>>();
    unsupported_operations.sort();
    unsupported_operations.dedup();
    let degradation = (!unsupported_operations.is_empty()).then(|| RosettaDegradation {
        code: "provider_operation_unsupported".into(),
        message: "one or more requested operations are unsupported".into(),
        recoverable: true,
        resolution: Some("use an advertised canonical operation_id".into()),
    });
    RosettaNegotiationResponse {
        contract_version: ROSETTA_PROVIDER_CONTRACT_VERSION,
        state: if degradation.is_some() {
            RosettaProviderState::Unsupported
        } else {
            RosettaProviderState::Current
        },
        authority,
        operations: supported,
        unsupported_operations,
        coordinated_consumer_follow_up: COORDINATED_ROSETTA_FOLLOW_UP,
        degradation,
    }
}

/// Return the Rosetta subset directly from the canonical operation registry.
#[must_use]
pub fn capabilities() -> Vec<RosettaOperationCapability> {
    let mut capabilities = SUPPORTED_OPERATIONS
        .iter()
        .filter_map(|id| operation_registry::operation(id.as_str()))
        .filter(|descriptor| {
            !operation_registry::legacy_only_operation(descriptor.id)
                && descriptor
                    .transports
                    .iter()
                    .any(|binding| binding.transport == Transport::Provider)
        })
        .map(|descriptor| RosettaOperationCapability {
            operation_id: descriptor.id.as_str(),
            input_contract: descriptor.input_contract.as_str(),
            output_contract: descriptor.output_contract.as_str(),
            application_service: descriptor.application_service.as_str(),
            bounds: descriptor.bounds,
            read_only: descriptor.mutability == operation_registry::MutabilityClass::ReadOnly,
        })
        .collect::<Vec<_>>();
    capabilities.sort_by_key(|capability| capability.operation_id);
    capabilities
}

/// Optional authoritative datasets supplied by a transport adapter.
#[derive(Clone, Copy, Debug, Default)]
pub struct RosettaProviderDataset<'a> {
    pub context: Option<&'a DatasetContext>,
    pub v6_records: Option<&'a [V6Record]>,
    pub change_records: Option<&'a [ElementChangeLedgerRecord]>,
    /// Exact canonical retained checkpoint artifact bytes. Absence is empty history.
    pub retained_checkpoint_source: Option<&'a [u8]>,
}

/// Git range accepted by the canonical impact service.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum RosettaImpactRange {
    #[default]
    Worktree,
    Staged,
    RefPair {
        base: String,
        head: String,
    },
}

impl RosettaImpactRange {
    fn change_mode(&self) -> ChangeMode {
        match self {
            Self::Worktree => ChangeMode::Worktree,
            Self::Staged => ChangeMode::Staged,
            Self::RefPair { base, head } => ChangeMode::RefPair {
                base: base.clone(),
                head: head.clone(),
            },
        }
    }
}

/// Supported requests. Every selector is explicit structural input.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(tag = "operation", deny_unknown_fields)]
pub enum RosettaOperationRequest {
    #[serde(rename = "structural.node")]
    ExactAnchor {
        anchor: String,
        #[serde(default = "default_limit")]
        related_limit: usize,
    },
    #[serde(rename = "structural.graph")]
    Graph {
        #[serde(default)]
        anchor: Option<String>,
        #[serde(default = "default_graph_depth")]
        depth: usize,
        #[serde(default = "default_limit")]
        limit: usize,
    },
    #[serde(rename = "structural.impact")]
    Impact {
        #[serde(default)]
        range: RosettaImpactRange,
        #[serde(default = "default_impact_depth")]
        max_depth: usize,
        #[serde(default = "default_limit")]
        limit: usize,
        #[serde(default)]
        require_current: bool,
    },
    #[serde(rename = "structural.current")]
    Current {
        #[serde(default)]
        languages: Vec<String>,
    },
    #[serde(rename = "structural.freshness")]
    Freshness,
    #[serde(rename = "architecture.assertion.list")]
    AcceptedAssertions {
        applicability: Box<ApplicabilityContext>,
        #[serde(default)]
        workflow_continuation: Option<String>,
    },
    #[serde(rename = "architecture.reconciliation.list")]
    ReconciliationFindings {
        #[serde(default)]
        workflow_continuation: Option<String>,
    },
    #[serde(rename = "architecture.reconciliation.checkpoint.list")]
    RetainedCheckpointHistory {
        #[serde(default)]
        query: Box<RetainedCheckpointQueryRequest>,
    },
    #[serde(rename = "architecture.explain")]
    RetainedExplanation { request: Box<WorkflowRequest> },
    #[serde(rename = "change.inspect")]
    ChangeProvenance {
        #[serde(default)]
        workflow_continuation: Option<String>,
    },
    #[serde(rename = "architecture.intent.view")]
    WorkingIntentView {
        #[serde(default)]
        request: Box<working_intent_workflow::WorkingIntentViewRequest>,
    },
    #[serde(rename = "architecture.intent.derive")]
    WorkingIntentDerive {
        request: Box<working_intent_workflow::WorkingIntentDeriveRequest>,
    },
    #[serde(rename = "architecture.intent.pin")]
    WorkingIntentPin {
        request: Box<working_intent_workflow::WorkingIntentPinRequest>,
    },
    #[serde(rename = "architecture.intent.accept")]
    WorkingIntentAccept {
        request: Box<working_intent_workflow::WorkingIntentAcceptRequest>,
    },
    #[serde(rename = "architecture.correspondence.resolve")]
    WorkingCorrespondenceResolve {
        request: Box<working_intent_workflow::WorkingIntentResolveRequest>,
    },
    #[serde(rename = "architecture.correspondence.resolve_batch")]
    WorkingCorrespondenceResolveBatch {
        request: Box<working_intent_workflow::WorkingIntentBatchRequest>,
    },
    #[serde(rename = "architecture.reconcile")]
    WorkingReconcile {
        request: Box<working_intent_workflow::WorkingIntentReconcileRequest>,
    },
}

impl RosettaOperationRequest {
    const fn operation_id(&self) -> OperationId {
        match self {
            Self::ExactAnchor { .. } => OperationId::StructuralNode,
            Self::Graph { .. } => OperationId::StructuralGraph,
            Self::Impact { .. } => OperationId::StructuralImpact,
            Self::Current { .. } => OperationId::StructuralCurrent,
            Self::Freshness => OperationId::StructuralFreshness,
            Self::AcceptedAssertions { .. } => OperationId::ArchitectureAssertionList,
            Self::ReconciliationFindings { .. } => OperationId::ArchitectureReconciliationList,
            Self::RetainedCheckpointHistory { .. } => {
                OperationId::ArchitectureReconciliationCheckpointList
            }
            Self::RetainedExplanation { .. } => OperationId::ArchitectureExplain,
            Self::ChangeProvenance { .. } => OperationId::ChangeInspect,
            Self::WorkingIntentView { .. } => OperationId::ArchitectureIntentView,
            Self::WorkingIntentDerive { .. } => OperationId::ArchitectureIntentDerive,
            Self::WorkingIntentPin { .. } => OperationId::ArchitectureIntentPin,
            Self::WorkingIntentAccept { .. } => OperationId::ArchitectureIntentAccept,
            Self::WorkingCorrespondenceResolve { .. } => {
                OperationId::ArchitectureCorrespondenceResolve
            }
            Self::WorkingCorrespondenceResolveBatch { .. } => {
                OperationId::ArchitectureCorrespondenceResolveBatch
            }
            Self::WorkingReconcile { .. } => OperationId::ArchitectureReconcile,
        }
    }
}

/// Provider request. `task_metadata` is deliberately ignored and never echoed.
#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct RosettaProviderRequest {
    pub schema_version: String,
    #[serde(default)]
    pub task_metadata: Option<Value>,
    #[serde(default)]
    pub projection: StructuralProjectionRequest,
    #[serde(flatten)]
    pub operation: RosettaOperationRequest,
}

/// Common response for successful and explicitly degraded provider calls.
#[derive(Debug, PartialEq, Serialize)]
pub struct RosettaProviderResponse {
    pub schema_version: &'static str,
    pub operation_id: String,
    pub state: RosettaProviderState,
    pub authority: RosettaAuthorityBoundary,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub degradation: Option<RosettaDegradation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output: Option<StructuralResponseEnvelope>,
    /// Recorded-exact retained history output, independent of structural freshness.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retained_output: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_value: Option<Value>,
}

/// Execute one read-only provider operation over supplied Elements authorities.
#[must_use]
pub fn execute(
    dataset: RosettaProviderDataset<'_>,
    request: &RosettaProviderRequest,
) -> RosettaProviderResponse {
    let operation_id = request.operation.operation_id().as_str();
    if request.schema_version != ROSETTA_PROVIDER_CONTRACT_VERSION {
        return degraded(
            operation_id,
            RosettaProviderState::Incompatible,
            "provider_contract_incompatible",
            "request contract is incompatible with this provider",
            true,
            Some(format!(
                "use schema_version {ROSETTA_PROVIDER_CONTRACT_VERSION}"
            )),
        );
    }
    if matches!(
        request.operation,
        RosettaOperationRequest::RetainedCheckpointHistory { .. }
            | RosettaOperationRequest::RetainedExplanation { .. }
    ) {
        return retained_response(dataset, request, operation_id);
    }
    let Some(context) = dataset.context else {
        return degraded(
            operation_id,
            RosettaProviderState::Missing,
            "structural_dataset_missing",
            "the Elements structural dataset is unavailable",
            true,
            Some("provide or generate the Elements scaffold".into()),
        );
    };
    if is_working_intent_operation(&request.operation) {
        let value = match authoritative_result(context, dataset, &request.operation) {
            Ok(value) => value,
            Err(error) => return from_machine_error(operation_id, &error),
        };
        let (state, degradation) = freshness_degradation(context);
        return RosettaProviderResponse {
            schema_version: ROSETTA_PROVIDER_CONTRACT_VERSION,
            operation_id: operation_id.into(),
            state,
            authority: RosettaAuthorityBoundary::default(),
            degradation,
            output: None,
            retained_output: None,
            output_value: Some(value),
        };
    }
    let authoritative = match authoritative_result(context, dataset, &request.operation) {
        Ok(result) => result,
        Err(error) => return from_machine_error(operation_id, &error),
    };
    let mut projection = request.projection.clone();
    if let RosettaOperationRequest::Graph { limit, .. } = &request.operation
        && projection.maximum_items.is_none()
    {
        projection.maximum_items = Some(*limit);
    }
    if operation_id == OperationId::StructuralCurrent.as_str() && projection.maximum_items.is_none()
    {
        projection.maximum_items = operation_registry::operation(operation_id)
            .map(|operation| operation.bounds.maximum_items);
    }
    let output = if let RosettaOperationRequest::Graph {
        anchor,
        depth,
        limit,
    } = &request.operation
    {
        let query = serde_json::json!({"anchor": anchor, "depth": depth, "limit": limit});
        project_structural_query_at_snapshot(
            operation_id,
            &authoritative,
            &context.structural_freshness,
            &projection,
            &structural_snapshot_binding(context),
            &query,
        )
    } else {
        project_structural_result(
            operation_id,
            &authoritative,
            &context.structural_freshness,
            &projection,
        )
    };
    let output = match output {
        Ok(output) => output,
        Err(error) => return from_machine_error(operation_id, &error),
    };
    let (state, degradation) = freshness_degradation(context);
    RosettaProviderResponse {
        schema_version: ROSETTA_PROVIDER_CONTRACT_VERSION,
        operation_id: operation_id.into(),
        state,
        authority: RosettaAuthorityBoundary::default(),
        degradation,
        output: Some(output),
        retained_output: None,
        output_value: None,
    }
}

fn structural_snapshot_binding(context: &DatasetContext) -> crate::session_cache::SnapshotBinding {
    if let Ok(Some(cache)) = context.selected_structural_cache()
        && let Ok(Some(snapshot)) = cache.selected_snapshot()
    {
        return crate::session_cache::SnapshotBinding {
            snapshot_id: snapshot.snapshot_id,
            content_witness: snapshot.content_witness,
        };
    }

    let bytes = fs::read(&context.dataset_path).unwrap_or_default();
    let mut digest = Sha256::new();
    digest.update(b"elements.provider.dataset-snapshot/1\0");
    digest.update(bytes.len().to_be_bytes());
    digest.update(bytes);
    let dataset_witness = format!("sha256:{:x}", digest.finalize());
    crate::session_cache::SnapshotBinding {
        snapshot_id: format!("dataset:{dataset_witness}"),
        content_witness: context
            .structural_freshness
            .recorded_witness
            .clone()
            .unwrap_or(dataset_witness),
    }
}

fn is_working_intent_operation(request: &RosettaOperationRequest) -> bool {
    matches!(
        request,
        RosettaOperationRequest::WorkingIntentView { .. }
            | RosettaOperationRequest::WorkingIntentDerive { .. }
            | RosettaOperationRequest::WorkingIntentPin { .. }
            | RosettaOperationRequest::WorkingIntentAccept { .. }
            | RosettaOperationRequest::WorkingCorrespondenceResolve { .. }
            | RosettaOperationRequest::WorkingCorrespondenceResolveBatch { .. }
            | RosettaOperationRequest::WorkingReconcile { .. }
    )
}

fn retained_response(
    dataset: RosettaProviderDataset<'_>,
    provider_request: &RosettaProviderRequest,
    operation_id: &str,
) -> RosettaProviderResponse {
    let source = dataset.retained_checkpoint_source.unwrap_or(&[]);
    let result: Result<Value, MachineError> = (|| match &provider_request.operation {
        RosettaOperationRequest::RetainedCheckpointHistory { query } => {
            let mut data =
                retained_reconciliation_checkpoint_query::query_retained_checkpoint_bytes(
                    source, query,
                )?;
            let overhead = retained_provider_overhead(operation_id, &data)?;
            retained_reconciliation_checkpoint_query::enforce_query_envelope_overhead(
                &mut data, query, overhead,
            )?;
            serialize(data)
        }
        RosettaOperationRequest::RetainedExplanation { request } => {
            let mut data =
                retained_reconciliation_checkpoint_query::explain_retained_reconciliation_bytes(
                    source, request,
                )?;
            let overhead = retained_provider_overhead(operation_id, &data)?;
            retained_reconciliation_checkpoint_query::enforce_explanation_envelope_overhead(
                &mut data, request, overhead,
            )?;
            serialize(data)
        }
        _ => Err(MachineError::new(
            ErrorKind::InvalidInput,
            "retained provider dispatch received a structural operation",
            false,
        )),
    })();
    match result {
        Ok(value) => current_retained_response(operation_id, value),
        Err(error) => from_machine_error(operation_id, &error),
    }
}

fn retained_provider_overhead(
    operation_id: &str,
    data: &impl Serialize,
) -> Result<usize, MachineError> {
    let data_value = serialize(data)?;
    let data_bytes = serde_json::to_vec(&data_value)
        .map_err(|error| {
            MachineError::new(
                ErrorKind::Internal,
                format!("serialize retained provider data: {error}"),
                false,
            )
        })?
        .len();
    let wrapper = current_retained_response(operation_id, data_value);
    let wrapped_bytes = serde_json::to_vec(&wrapper)
        .map_err(|error| {
            MachineError::new(
                ErrorKind::Internal,
                format!("serialize retained provider response: {error}"),
                false,
            )
        })?
        .len();
    Ok(wrapped_bytes.saturating_sub(data_bytes))
}

fn current_retained_response(operation_id: &str, value: Value) -> RosettaProviderResponse {
    RosettaProviderResponse {
        schema_version: ROSETTA_PROVIDER_CONTRACT_VERSION,
        operation_id: operation_id.into(),
        state: RosettaProviderState::Current,
        authority: RosettaAuthorityBoundary::default(),
        degradation: None,
        output: None,
        retained_output: Some(value),
        output_value: None,
    }
}

#[allow(clippy::too_many_lines)] // One exhaustive dispatch over the advertised provider surface.
fn authoritative_result(
    context: &DatasetContext,
    dataset: RosettaProviderDataset<'_>,
    request: &RosettaOperationRequest,
) -> Result<Value, MachineError> {
    match request {
        RosettaOperationRequest::ExactAnchor {
            anchor,
            related_limit,
        } => {
            validate_limit(*related_limit)?;
            serialize(robot_read::node(
                context,
                anchor,
                &RobotFilter {
                    limit: Some(*related_limit),
                    ..RobotFilter::default()
                },
            )?)
        }
        RosettaOperationRequest::Graph {
            anchor,
            depth,
            limit,
        } => {
            validate_limit(*limit)?;
            if *depth > MAX_GRAPH_DEPTH {
                return Err(incompatible_bound("graph depth", MAX_GRAPH_DEPTH));
            }
            let root_id = anchor
                .as_ref()
                .map(|anchor| {
                    robot_read::node(
                        context,
                        anchor,
                        &RobotFilter {
                            limit: Some(1),
                            ..RobotFilter::default()
                        },
                    )
                    .map(|node| node.id)
                })
                .transpose()?;
            serialize(robot_graph::graph_page(
                &context.model,
                &GraphFilter::default(),
                root_id.as_deref(),
                *depth,
                0,
                usize::MAX,
            ))
        }
        RosettaOperationRequest::Impact {
            range,
            max_depth,
            limit,
            require_current,
        } => {
            validate_limit(*limit)?;
            if *max_depth > MAX_IMPACT_DEPTH {
                return Err(incompatible_bound("impact depth", MAX_IMPACT_DEPTH));
            }
            if context.repository_root.is_none() {
                return Err(MachineError::new(
                    ErrorKind::Unsupported,
                    "impact requires an available Git worktree",
                    true,
                )
                .with_detail("required_capability", "git_worktree"));
            }
            let mut result = ImpactService::default().analyze_with_options(
                context,
                &range.change_mode(),
                Some(*max_depth),
                *require_current,
            )?;
            result.bound(*limit);
            serialize(result)
        }
        RosettaOperationRequest::Current { languages } => {
            let root = context.repository_root.as_deref().ok_or_else(|| {
                MachineError::new(
                    ErrorKind::Unsupported,
                    "current overlay requires an available Git worktree",
                    true,
                )
                .with_detail("required_capability", "git_worktree")
            })?;
            let changes = GitChangeSource.changes(root, &ChangeMode::Worktree)?;
            let changed_paths = changes
                .into_iter()
                .flat_map(|change| {
                    std::iter::once(change.path)
                        .chain(change.old_path)
                        .collect::<Vec<_>>()
                })
                .collect::<BTreeSet<_>>();
            let overlay = crate::current_overlay::build_for_context(
                context,
                &crate::scaffold::ScaffoldOptions {
                    languages: languages.iter().cloned().collect(),
                },
                &changed_paths,
            )
            .map_err(|error| {
                MachineError::new(
                    ErrorKind::InvalidInput,
                    format!("build current overlay: {error}"),
                    true,
                )
            })?;
            serialize(overlay.document())
        }
        RosettaOperationRequest::Freshness => serialize(&context.structural_freshness),
        RosettaOperationRequest::AcceptedAssertions {
            applicability,
            workflow_continuation,
        } => workflow_result(
            dataset,
            WorkflowSelection::AcceptedAssertions,
            Some(applicability.as_ref()),
            workflow_continuation.as_deref(),
        ),
        RosettaOperationRequest::ReconciliationFindings {
            workflow_continuation,
        } => workflow_result(
            dataset,
            WorkflowSelection::ReconciliationFindings,
            None,
            workflow_continuation.as_deref(),
        ),
        RosettaOperationRequest::ChangeProvenance {
            workflow_continuation,
        } => workflow_result(
            dataset,
            WorkflowSelection::ChangeProvenance,
            None,
            workflow_continuation.as_deref(),
        ),
        RosettaOperationRequest::WorkingIntentView { request } => {
            let root = context.repository_root.as_deref().ok_or_else(|| {
                MachineError::new(
                    ErrorKind::Unsupported,
                    "working intent requires an available repository",
                    true,
                )
            })?;
            serialize(working_intent_workflow::view(root, request.as_ref())?)
        }
        RosettaOperationRequest::WorkingIntentDerive { request } => {
            let root = context.repository_root.as_deref().ok_or_else(|| {
                MachineError::new(
                    ErrorKind::Unsupported,
                    "working intent derivation requires an available repository",
                    true,
                )
            })?;
            serialize(working_intent_workflow::derive(root, request.as_ref())?)
        }
        RosettaOperationRequest::WorkingIntentPin { request } => {
            let root = context.repository_root.as_deref().ok_or_else(|| {
                MachineError::new(
                    ErrorKind::Unsupported,
                    "working intent pinning requires an available repository",
                    true,
                )
            })?;
            serialize(working_intent_workflow::pin(root, request.as_ref())?)
        }
        RosettaOperationRequest::WorkingIntentAccept { request } => {
            let root = context.repository_root.as_deref().ok_or_else(|| {
                MachineError::new(
                    ErrorKind::Unsupported,
                    "working intent acceptance requires an available repository",
                    true,
                )
            })?;
            serialize(working_intent_workflow::accept(root, request.as_ref())?)
        }
        RosettaOperationRequest::WorkingCorrespondenceResolve { request } => {
            let root = context.repository_root.as_deref().ok_or_else(|| {
                MachineError::new(
                    ErrorKind::Unsupported,
                    "working correspondence requires an available repository",
                    true,
                )
            })?;
            serialize(working_intent_workflow::resolve(root, request.as_ref())?)
        }
        RosettaOperationRequest::WorkingCorrespondenceResolveBatch { request } => {
            let root = context.repository_root.as_deref().ok_or_else(|| {
                MachineError::new(
                    ErrorKind::Unsupported,
                    "working correspondence requires an available repository",
                    true,
                )
            })?;
            serialize(working_intent_workflow::resolve_batch(
                root,
                request.as_ref(),
            )?)
        }
        RosettaOperationRequest::WorkingReconcile { request } => {
            let root = context.repository_root.as_deref().ok_or_else(|| {
                MachineError::new(
                    ErrorKind::Unsupported,
                    "working reconciliation requires an available repository",
                    true,
                )
            })?;
            serialize(working_intent_workflow::reconcile(root, request.as_ref())?)
        }
        RosettaOperationRequest::RetainedCheckpointHistory { .. }
        | RosettaOperationRequest::RetainedExplanation { .. } => Err(MachineError::new(
            ErrorKind::Internal,
            "retained provider operation reached structural dispatch",
            false,
        )),
    }
}

#[derive(Clone, Copy)]
enum WorkflowSelection {
    AcceptedAssertions,
    ReconciliationFindings,
    ChangeProvenance,
}

impl WorkflowSelection {
    const fn as_str(self) -> &'static str {
        match self {
            Self::AcceptedAssertions => "accepted_assertions",
            Self::ReconciliationFindings => "reconciliation_findings",
            Self::ChangeProvenance => "change_provenance",
        }
    }
}

fn workflow_result(
    dataset: RosettaProviderDataset<'_>,
    selection: WorkflowSelection,
    applicability: Option<&ApplicabilityContext>,
    continuation: Option<&str>,
) -> Result<Value, MachineError> {
    let records = dataset.v6_records.ok_or_else(|| {
        MachineError::new(
            ErrorKind::NotFound,
            "native v6 architecture records are unavailable",
            true,
        )
        .with_detail("record_family", "architecture")
    })?;
    let change_records = dataset.change_records.unwrap_or(&[]);
    let evaluator = V6ArchitectureEvaluator::new(WorkflowDataset {
        v6_records: records,
        change_records,
    });
    let evaluator = evaluator?;
    let mut items = match selection {
        WorkflowSelection::AcceptedAssertions => evaluator
            .plan(&[], applicability)
            .into_iter()
            .filter(|item| {
                matches!(
                    item,
                    WorkflowItem::PlannedAssertion(assertion)
                        if assertion.lifecycle == elements_schema::AssertionLifecycle::Accepted
                )
            })
            .collect::<Vec<_>>(),
        WorkflowSelection::ReconciliationFindings => records
            .iter()
            .filter_map(|record| match record {
                V6Record::Reconciliation(value) => {
                    Some(WorkflowItem::Reconciliation(value.clone()))
                }
                _ => None,
            })
            .collect(),
        WorkflowSelection::ChangeProvenance => change_records
            .iter()
            .cloned()
            .map(WorkflowItem::ElementChange)
            .collect(),
    };
    items.sort_by_key(|item| serde_json::to_string(item).unwrap_or_default());
    let offset = decode_provider_continuation(selection, continuation)?;
    if offset > items.len() {
        return Err(MachineError::new(
            ErrorKind::InvalidInput,
            "provider continuation is beyond the retained result",
            true,
        ));
    }
    let end = (offset + MAX_PAGE_ITEMS).min(items.len());
    let page = items[offset..end].to_vec();
    let next_continuation = (end < items.len()).then(|| format!("{}:{end}", selection.as_str()));
    serialize(serde_json::json!({
        "selection": selection.as_str(),
        "workflow_schema_version": workflow_v6::WORKFLOW_SCHEMA_VERSION,
        "authority": "elements_architecture_records_only",
        "source_content_witness": evaluator.source_content_witness(),
        "items": page,
        "page": {
            "offset": offset,
            "returned": end - offset,
            "total": items.len(),
            "next_continuation": next_continuation
        }
    }))
}

fn decode_provider_continuation(
    selection: WorkflowSelection,
    continuation: Option<&str>,
) -> Result<usize, MachineError> {
    let Some(continuation) = continuation else {
        return Ok(0);
    };
    let prefix = format!("{}:", selection.as_str());
    continuation
        .strip_prefix(&prefix)
        .and_then(|offset| offset.parse().ok())
        .ok_or_else(|| {
            MachineError::new(
                ErrorKind::InvalidInput,
                "provider continuation is malformed or belongs to another operation",
                true,
            )
        })
}

fn validate_limit(limit: usize) -> Result<(), MachineError> {
    if (1..=MAX_PAGE_ITEMS).contains(&limit) {
        Ok(())
    } else {
        Err(incompatible_bound("item limit", MAX_PAGE_ITEMS))
    }
}

fn incompatible_bound(name: &str, maximum: usize) -> MachineError {
    MachineError::new(
        ErrorKind::InvalidInput,
        format!("{name} is outside the supported bound"),
        true,
    )
    .with_detail("maximum", maximum.to_string())
}

fn serialize(value: impl Serialize) -> Result<Value, MachineError> {
    serde_json::to_value(value).map_err(|error| {
        MachineError::new(
            ErrorKind::Internal,
            format!("serialize Rosetta provider result: {error}"),
            false,
        )
    })
}

fn freshness_degradation(
    context: &DatasetContext,
) -> (RosettaProviderState, Option<RosettaDegradation>) {
    match context.structural_freshness.state {
        StructuralFreshnessState::Current => (RosettaProviderState::Current, None),
        StructuralFreshnessState::Stale => (
            RosettaProviderState::Stale,
            Some(RosettaDegradation {
                code: structural_freshness_code(context.structural_freshness.code).into(),
                message: "structural source contents differ from the scaffold witness".into(),
                recoverable: true,
                resolution: Some("run elr scaffold --repo .".into()),
            }),
        ),
        StructuralFreshnessState::Unknown => (
            RosettaProviderState::Unknown,
            Some(RosettaDegradation {
                code: structural_freshness_code(context.structural_freshness.code).into(),
                message: "structural freshness cannot be established".into(),
                recoverable: true,
                resolution: Some("generate a witnessed scaffold in a Git worktree".into()),
            }),
        ),
        StructuralFreshnessState::Invalid => (
            RosettaProviderState::Incompatible,
            Some(RosettaDegradation {
                code: structural_freshness_code(context.structural_freshness.code).into(),
                message: "the scaffold source witness is incompatible".into(),
                recoverable: true,
                resolution: Some("regenerate the scaffold with this Elements provider".into()),
            }),
        ),
    }
}

const fn structural_freshness_code(code: StructuralFreshnessCode) -> &'static str {
    match code {
        StructuralFreshnessCode::SourceSnapshotCurrent => "source_snapshot_current",
        StructuralFreshnessCode::SourceSnapshotChanged => "source_snapshot_changed",
        StructuralFreshnessCode::ScaffoldMissing => "scaffold_missing",
        StructuralFreshnessCode::SourceSnapshotMissing => "source_snapshot_missing",
        StructuralFreshnessCode::SourceSnapshotInvalid => "source_snapshot_invalid",
        StructuralFreshnessCode::RepositoryUnavailable => "repository_unavailable",
        StructuralFreshnessCode::SourceInspectionFailed => "source_inspection_failed",
    }
}

fn from_machine_error(operation_id: &str, error: &MachineError) -> RosettaProviderResponse {
    let state = match error.kind {
        ErrorKind::NotFound => RosettaProviderState::Missing,
        ErrorKind::Unsupported => RosettaProviderState::Unsupported,
        ErrorKind::StaleState => RosettaProviderState::Stale,
        ErrorKind::InvalidInput | ErrorKind::Conflict | ErrorKind::IncompatibleAuthority => {
            RosettaProviderState::Incompatible
        }
        ErrorKind::Internal => RosettaProviderState::Unknown,
    };
    degraded(
        operation_id,
        state,
        error
            .details
            .get("code")
            .map_or(error.kind.as_str(), String::as_str),
        &error.message,
        error.recoverable,
        error.details.get("resolution").cloned(),
    )
}

fn degraded(
    operation_id: &str,
    state: RosettaProviderState,
    code: &str,
    message: &str,
    recoverable: bool,
    resolution: Option<String>,
) -> RosettaProviderResponse {
    RosettaProviderResponse {
        schema_version: ROSETTA_PROVIDER_CONTRACT_VERSION,
        operation_id: operation_id.into(),
        state,
        authority: RosettaAuthorityBoundary::default(),
        degradation: Some(RosettaDegradation {
            code: code.into(),
            message: message.into(),
            recoverable,
            resolution,
        }),
        output: None,
        retained_output: None,
        output_value: None,
    }
}

const fn default_limit() -> usize {
    operation_registry::DEFAULT_PAGE_ITEMS
}

const fn default_graph_depth() -> usize {
    1
}

const fn default_impact_depth() -> usize {
    crate::robot_impact::DEFAULT_IMPACT_DEPTH
}

#[cfg(test)]
mod tests {
    use std::{fs, process::Command};

    use crate::{
        DEFAULT_SCAFFOLD,
        freshness::{StructuralFreshnessCode, StructuralFreshnessState},
        reconciliation_bundle::build_reconciliation_bundle,
        retained_reconciliation_checkpoint_store::retain_reconciliation_checkpoint,
        structural_output::{StructuralDetail, StructuralProjectionRequest},
        workflow_v6::{
            WORKFLOW_SCHEMA_VERSION, WorkflowDetail, WorkflowOperationRequest, WorkflowPageRequest,
            WorkflowRole,
        },
    };

    use super::*;

    fn context() -> (tempfile::TempDir, DatasetContext) {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join(".elements")).unwrap();
        let scaffold = root.path().join(DEFAULT_SCAFFOLD);
        fs::write(
            &scaffold,
            concat!(
                "{\"record_type\":\"model\",\"id\":\"model:test\",\"name\":\"test\",\"version\":\"0.1.0\"}\n",
                "{\"record_type\":\"element\",\"id\":\"repo\",\"kind\":\"codebase\",\"name\":\"test\",\"semantic_locator\":{\"kind\":\"codebase\"},\"provenance\":\"declared\",\"confidence\":1.0}\n",
                "{\"record_type\":\"element\",\"id\":\"file:a\",\"kind\":\"file\",\"name\":\"a.rs\",\"language\":\"rust\",\"semantic_locator\":{\"kind\":\"file\",\"language\":\"rust\",\"repo_relative_path\":\"src/a.rs\"},\"provenance\":\"extracted\",\"confidence\":1.0}\n",
                "{\"record_type\":\"element\",\"id\":\"file:b\",\"kind\":\"file\",\"name\":\"b.rs\",\"language\":\"rust\",\"semantic_locator\":{\"kind\":\"file\",\"language\":\"rust\",\"repo_relative_path\":\"src/b.rs\"},\"provenance\":\"extracted\",\"confidence\":1.0}\n",
                "{\"record_type\":\"dependency\",\"id\":\"dep:a-b\",\"source\":\"file:a\",\"target\":\"file:b\",\"kind\":\"import\",\"provenance\":\"extracted\",\"confidence\":1.0}\n",
            ),
        )
        .unwrap();
        let context = DatasetContext::load(Some(&scaffold), root.path()).unwrap();
        (root, context)
    }

    fn directory_context() -> (tempfile::TempDir, DatasetContext) {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join(".elements")).unwrap();
        let scaffold = root.path().join(DEFAULT_SCAFFOLD);
        fs::write(
            &scaffold,
            concat!(
                "{\"record_type\":\"model\",\"id\":\"model:test\",\"name\":\"test\",\"version\":\"0.1.0\"}\n",
                "{\"record_type\":\"element\",\"id\":\"repo\",\"kind\":\"codebase\",\"name\":\"test\",\"semantic_locator\":{\"kind\":\"codebase\"}}\n",
                "{\"record_type\":\"element\",\"id\":\"dir:src\",\"kind\":\"directory\",\"name\":\"src\",\"structural_level\":\"directory\",\"semantic_locator\":{\"kind\":\"directory\",\"repo_relative_path\":\"src\"}}\n",
                "{\"record_type\":\"element\",\"id\":\"pkg:app\",\"kind\":\"package\",\"name\":\"app\",\"language\":\"rust\",\"semantic_locator\":{\"kind\":\"package\",\"language\":\"rust\",\"package_path\":\"src\",\"repo_relative_path\":\"src\"}}\n",
                "{\"record_type\":\"element\",\"id\":\"file:lib\",\"kind\":\"file\",\"name\":\"lib.rs\",\"language\":\"rust\",\"semantic_locator\":{\"kind\":\"file\",\"language\":\"rust\",\"repo_relative_path\":\"src/lib.rs\"}}\n",
                "{\"record_type\":\"containment\",\"id\":\"repo-src\",\"parent\":\"repo\",\"child\":\"dir:src\",\"containment_type\":\"physical\",\"is_primary\":true}\n",
                "{\"record_type\":\"containment\",\"id\":\"src-package\",\"parent\":\"dir:src\",\"child\":\"pkg:app\",\"containment_type\":\"package\",\"is_primary\":true}\n",
                "{\"record_type\":\"containment\",\"id\":\"package-file\",\"parent\":\"pkg:app\",\"child\":\"file:lib\",\"containment_type\":\"file\",\"is_primary\":true}\n"
            ),
        )
        .unwrap();
        let context = DatasetContext::load(Some(&scaffold), root.path()).unwrap();
        (root, context)
    }

    fn request(value: Value) -> RosettaProviderRequest {
        serde_json::from_value(value).unwrap()
    }

    fn provider_request(operation: &Value) -> RosettaProviderRequest {
        let mut object = operation.as_object().unwrap().clone();
        object.insert(
            "schema_version".into(),
            Value::String(ROSETTA_PROVIDER_CONTRACT_VERSION.into()),
        );
        object.insert(
            "projection".into(),
            serde_json::json!({
                "detail": "evidence",
                "maximum_bytes": 65536
            }),
        );
        request(Value::Object(object))
    }

    fn workflow_dataset() -> crate::change_provider::LoadedV6WorkflowDataset {
        let architecture = include_str!("../../../testdata/specification-v6/wire-contracts.jsonl")
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect::<Vec<_>>();
        let changes = include_str!("../../../testdata/specification-v6/change-anchors.jsonl")
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect::<Vec<_>>();
        crate::change_provider::decode_v6_workflow_dataset(&architecture, &changes).unwrap()
    }

    fn retained_source(workflow: &crate::change_provider::LoadedV6WorkflowDataset) -> Vec<u8> {
        let retained = workflow
            .v6_records
            .iter()
            .find_map(|record| match record {
                V6Record::Reconciliation(record) => Some(record.clone()),
                _ => None,
            })
            .unwrap();
        let bundle = build_reconciliation_bundle(
            WorkflowDataset {
                v6_records: &workflow.v6_records,
                change_records: &workflow.change_records,
            },
            &WorkflowRequest {
                schema_version: WORKFLOW_SCHEMA_VERSION.into(),
                role: WorkflowRole::Implementer,
                detail: WorkflowDetail::Expert,
                page: WorkflowPageRequest::default(),
                operation: WorkflowOperationRequest::Reconcile {
                    applicability: retained.applicability,
                    snapshot: retained.snapshot,
                    producer_version: retained.producer_version,
                    evaluated_at: retained.evaluated_at,
                },
            },
        )
        .unwrap()
        .bundle;
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join(".elements")).unwrap();
        retain_reconciliation_checkpoint(
            root.path(),
            &bundle,
            &elements_schema::compute_retained_checkpoint_source_witness(&[]),
        )
        .unwrap();
        fs::read(
            root.path()
                .join(elements_schema::RETAINED_RECONCILIATION_CHECKPOINT_PATH),
        )
        .unwrap()
    }

    fn execute_with(
        context: &DatasetContext,
        workflow: &crate::change_provider::LoadedV6WorkflowDataset,
        request: &RosettaProviderRequest,
    ) -> RosettaProviderResponse {
        execute(
            RosettaProviderDataset {
                context: Some(context),
                v6_records: Some(&workflow.v6_records),
                change_records: Some(&workflow.change_records),
                retained_checkpoint_source: None,
            },
            request,
        )
    }

    #[test]
    fn negotiation_uses_canonical_registry_and_preserves_authority_boundaries() {
        let fixture: RosettaNegotiationRequest = serde_json::from_value(serde_json::json!({
            "contract_version": "elements.rosetta-structural-provider/1.0",
            "requested_operations": [
                "structural.node",
                "architecture.intent.view",
                "change.inspect"
            ]
        }))
        .unwrap();
        let negotiated = negotiate(&fixture);
        assert_eq!(negotiated.state, RosettaProviderState::Current);
        assert!(negotiated.unsupported_operations.is_empty());
        assert!(
            negotiated
                .operations
                .windows(2)
                .all(|pair| pair[0].operation_id < pair[1].operation_id)
        );
        for capability in &negotiated.operations {
            let canonical = operation_registry::operation(capability.operation_id).unwrap();
            assert_eq!(capability.input_contract, canonical.input_contract.as_str());
            assert_eq!(
                capability.output_contract,
                canonical.output_contract.as_str()
            );
            assert_eq!(capability.bounds, canonical.bounds);
            assert!(capability.read_only);
        }
        assert_eq!(
            negotiated.authority.task_metadata_policy,
            "ignored_non_authoritative_metadata"
        );
        assert!(
            negotiated
                .authority
                .not_authoritative_for
                .contains(&"goals_intent_or_fulfillment")
        );
        assert!(
            negotiated
                .authority
                .not_authoritative_for
                .contains(&"beads_work_state_or_dependencies")
        );
        assert!(
            negotiated
                .authority
                .not_authoritative_for
                .contains(&"rosetta_cross_provider_orientation")
        );
        assert_eq!(
            negotiated.coordinated_consumer_follow_up,
            COORDINATED_ROSETTA_FOLLOW_UP
        );
    }

    #[test]
    fn negotiation_explicitly_degrades_unsupported_and_incompatible_requests() {
        let unsupported = negotiate(&RosettaNegotiationRequest {
            contract_version: ROSETTA_PROVIDER_CONTRACT_VERSION.into(),
            requested_operations: vec![
                "task.search".into(),
                "unknown.operation".into(),
                "task.search".into(),
            ],
        });
        assert_eq!(unsupported.state, RosettaProviderState::Unsupported);
        assert_eq!(
            unsupported.unsupported_operations,
            ["task.search", "unknown.operation"]
        );
        assert_eq!(
            unsupported.degradation.unwrap().code,
            "provider_operation_unsupported"
        );

        let incompatible = negotiate(&RosettaNegotiationRequest {
            contract_version: "elements.rosetta-structural-provider/9.0".into(),
            requested_operations: Vec::new(),
        });
        assert_eq!(incompatible.state, RosettaProviderState::Incompatible);
        assert_eq!(
            incompatible.degradation.unwrap().code,
            "provider_contract_incompatible"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn working_intent_provider_matches_canonical_view_and_derive_results() {
        let (root, _) = context();
        assert!(
            std::process::Command::new("git")
                .args(["init", "-q", "-b", "main"])
                .current_dir(root.path())
                .status()
                .unwrap()
                .success()
        );
        let context =
            DatasetContext::load(Some(&root.path().join(DEFAULT_SCAFFOLD)), root.path()).unwrap();
        let element = serde_json::from_value(serde_json::json!({
            "schema_version": "elements.intent-element/8.0",
            "record_type": "intent_element",
            "intent_element_id": "intent:provider",
            "revision_id": "revision:provider:1",
            "content_witness": format!("sha256:{}", "a".repeat(64)),
            "lifecycle": "working",
            "kind": "semantic/service",
            "name": "provider",
            "content": {"purpose": "transport parity"},
            "recorded_at": "2026-08-19T00:00:00Z"
        }))
        .unwrap();
        let mut workspace =
            crate::working_intent::WorkingIntentWorkspace::in_memory(root.path(), [element])
                .unwrap();
        workspace.replace_all(workspace.elements().clone()).unwrap();

        let view_request = provider_request(&serde_json::json!({
            "operation": "architecture.intent.view",
            "request": {}
        }));
        let direct_view = working_intent_workflow::view(
            root.path(),
            &working_intent_workflow::WorkingIntentViewRequest::default(),
        )
        .unwrap();
        let provider_view = execute(
            RosettaProviderDataset {
                context: Some(&context),
                ..RosettaProviderDataset::default()
            },
            &view_request,
        );
        assert_eq!(
            provider_view.output_value,
            Some(serde_json::to_value(direct_view).unwrap())
        );

        let pin = working_intent_workflow::pin(
            root.path(),
            &working_intent_workflow::WorkingIntentPinRequest {
                view: working_intent_workflow::WorkingIntentViewRequest::default(),
                provenance: crate::intent_pinning::IntentPinProvenance {
                    actor: elements_schema::V6Identity::new("agent:provider-test").unwrap(),
                    pinned_at: elements_schema::V6Identity::new("2026-08-19T00:01:00Z").unwrap(),
                },
            },
        )
        .unwrap();
        let mismatched_view = provider_request(&serde_json::json!({
            "operation": "architecture.intent.view",
            "request": {
                "pin_id": pin.pin_id,
                "version": {
                    "mode": "pinned",
                    "revision_id": "intent-pin:unrelated",
                    "witness": pin.view_witness,
                    "object_id": pin.object_id
                }
            }
        }));
        let mismatch = execute(
            RosettaProviderDataset {
                context: Some(&context),
                ..RosettaProviderDataset::default()
            },
            &mismatched_view,
        );
        assert_eq!(mismatch.state, RosettaProviderState::Incompatible);
        assert_eq!(mismatch.degradation.as_ref().unwrap().code, "conflict");
        assert!(
            mismatch
                .degradation
                .as_ref()
                .unwrap()
                .message
                .contains("revision mismatch")
        );

        let derive_value = serde_json::json!({
            "request": {
                "schema_version": "elements.as-built-working-derivation/1.0",
                "derivation_id": "derivation:provider",
                "policy": {
                    "policy_id": "policy:as-built",
                    "policy_version": "policy:as-built:1",
                    "source_scope": {
                        "scope_id": "scope:source",
                        "production_sources": "include",
                        "tests": "exclude",
                        "generated_code": "exclude",
                        "third_party_code": "exclude",
                        "unsupported_languages": "omit"
                    }
                }
            },
            "save": false
        });
        let derive_request = provider_request(&serde_json::json!({
            "operation": "architecture.intent.derive",
            "request": derive_value
        }));
        let canonical_request = serde_json::from_value(derive_value).unwrap();
        let direct_derive =
            working_intent_workflow::derive(root.path(), &canonical_request).unwrap();
        let provider_derive = execute(
            RosettaProviderDataset {
                context: Some(&context),
                ..RosettaProviderDataset::default()
            },
            &derive_request,
        );
        assert_eq!(
            provider_derive.output_value,
            Some(serde_json::to_value(direct_derive).unwrap())
        );
    }

    #[test]
    fn compatibility_fixture_consumes_exact_anchor_and_bounded_graph() {
        let (_root, context) = context();
        let anchor = request(serde_json::json!({
            "schema_version": "elements.rosetta-structural-provider/1.0",
            "operation": "structural.node",
            "anchor": "src/a.rs",
            "related_limit": 1
        }));
        let response = execute(
            RosettaProviderDataset {
                context: Some(&context),
                ..RosettaProviderDataset::default()
            },
            &anchor,
        );
        assert_eq!(response.operation_id, "structural.node");
        assert_eq!(response.output.as_ref().unwrap().result["id"], "file:a");

        let graph = provider_request(&serde_json::json!({
            "operation": "structural.graph",
            "anchor": "file:a",
            "depth": 1,
            "limit": 1
        }));
        let response = execute(
            RosettaProviderDataset {
                context: Some(&context),
                ..RosettaProviderDataset::default()
            },
            &graph,
        );
        let result = &response.output.as_ref().unwrap().result;
        assert_eq!(result["nodes"].as_array().unwrap().len(), 1);
        assert_eq!(result["nodes"][0]["id"], "file:a");
        assert_eq!(result["truncated"], true);
    }

    #[test]
    fn provider_graph_continuation_preserves_edges_and_rejects_changed_query() {
        let (_root, context) = context();
        let mut graph = provider_request(
            &serde_json::json!({"operation":"structural.graph", "anchor":"file:a", "depth":1, "limit":1}),
        );
        let dataset = || RosettaProviderDataset {
            context: Some(&context),
            ..RosettaProviderDataset::default()
        };
        let first = execute(dataset(), &graph).output.unwrap();
        graph.projection.continuation = first.continuation;
        let second = execute(dataset(), &graph).output.unwrap();
        assert_eq!(second.result["returned_nodes"], 0);
        assert_eq!(second.result["returned_edges"], 1);
        assert_eq!(second.result["nodes"].as_array().unwrap().len(), 2);
        assert_eq!(second.result["total_nodes"], 2);
        graph.operation = RosettaOperationRequest::Graph {
            anchor: Some("file:a".into()),
            depth: 2,
            limit: 1,
        };
        let changed = execute(dataset(), &graph);
        assert!(changed.output.is_none());
        assert_eq!(
            changed.degradation.unwrap().code,
            "STRUCTURAL_CONTINUATION_STALE"
        );
        graph.operation = RosettaOperationRequest::Graph {
            anchor: Some("file:a".into()),
            depth: 1,
            limit: 1,
        };
        graph.projection.continuation = second.continuation;
        let last = execute(dataset(), &graph).output.unwrap();
        assert_eq!(last.result["returned_nodes"], 1);
        assert!(last.continuation.is_none());
    }

    #[test]
    fn provider_preserves_directory_exact_anchor_and_graph_containment() {
        let (_root, context) = directory_context();
        let anchor = provider_request(&serde_json::json!({
            "operation": "structural.node",
            "anchor": "dir:src",
            "related_limit": 10
        }));
        let response = execute(
            RosettaProviderDataset {
                context: Some(&context),
                ..RosettaProviderDataset::default()
            },
            &anchor,
        );
        let node = &response.output.unwrap().result;
        assert_eq!(node["kind"], "directory");
        assert_eq!(node["path"], "src");
        assert_eq!(node["language"], "");
        assert_eq!(node["primary_parent_id"], "repo");
        assert_eq!(node["total_children"], 1);

        let graph = provider_request(&serde_json::json!({
            "operation": "structural.graph",
            "anchor": "dir:src",
            "depth": 2,
            "limit": 10
        }));
        let response = execute(
            RosettaProviderDataset {
                context: Some(&context),
                ..RosettaProviderDataset::default()
            },
            &graph,
        );
        let graph = &response.output.unwrap().result;
        assert!(
            graph["nodes"]
                .as_array()
                .unwrap()
                .iter()
                .any(|item| item["id"] == "dir:src" && item["kind"] == "directory")
        );
        assert!(
            graph["containments"]
                .as_array()
                .unwrap()
                .iter()
                .any(|edge| edge["parent_id"] == "dir:src"
                    && edge["child_id"] == "pkg:app"
                    && edge["is_primary"] == true)
        );
    }

    #[test]
    fn provider_exposes_current_overlay_with_explicit_identity_degradation() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join(".elements")).unwrap();
        fs::create_dir(root.path().join("src")).unwrap();
        fs::write(root.path().join("src/a.rs"), "pub fn a() {}\n").unwrap();
        let git = |args: &[&str]| {
            assert!(
                Command::new("git")
                    .arg("-C")
                    .arg(root.path())
                    .args(args)
                    .status()
                    .unwrap()
                    .success()
            );
        };
        git(&["init", "-q", "-b", "main"]);
        git(&["config", "user.email", "test@example.com"]);
        git(&["config", "user.name", "Test"]);
        git(&["add", "."]);
        git(&["commit", "-qm", "initial"]);
        fs::write(
            root.path().join(DEFAULT_SCAFFOLD),
            concat!(
                "{\"record_type\":\"model\",\"id\":\"model:test\",\"name\":\"test\",\"version\":\"0.1.0\"}\n",
                "{\"record_type\":\"element\",\"id\":\"file:a\",\"kind\":\"file\",\"name\":\"a.rs\",\"language\":\"rust\",\"semantic_locator\":{\"kind\":\"file\",\"language\":\"rust\",\"repo_relative_path\":\"src/a.rs\"}}\n"
            )
        )
        .unwrap();
        let context =
            DatasetContext::load(Some(&root.path().join(DEFAULT_SCAFFOLD)), root.path()).unwrap();
        let mut request = provider_request(&serde_json::json!({
            "operation": "structural.current"
        }));
        request.projection.detail = StructuralDetail::Concise;
        request.projection.maximum_items = Some(1);
        let response = execute(
            RosettaProviderDataset {
                context: Some(&context),
                ..RosettaProviderDataset::default()
            },
            &request,
        );
        assert_eq!(response.operation_id, "structural.current");
        let output = response.output.unwrap();
        assert_eq!(output.bounds.returned_items, 1);
        assert!(output.bounds.truncated);
        let continuation = output.continuation.clone().unwrap();
        assert!(continuation.starts_with("structural-page-v1|structural.current|concise|"));
        assert_eq!(output.result["completeness"], "indeterminate");
        assert!(
            output.result["elements"]
                .as_array()
                .unwrap()
                .iter()
                .any(|element| element["identity_state"] == "unregistered")
        );

        request.projection.continuation = Some(continuation);
        let next = execute(
            RosettaProviderDataset {
                context: Some(&context),
                ..RosettaProviderDataset::default()
            },
            &request,
        );
        let next_output = next.output.unwrap();
        assert_eq!(next_output.bounds.returned_items, 1);
        assert_eq!(next_output.result_witness, output.result_witness);

        request.projection.continuation = Some("not-a-current-token".into());
        let invalid = execute(
            RosettaProviderDataset {
                context: Some(&context),
                ..RosettaProviderDataset::default()
            },
            &request,
        );
        assert_eq!(
            invalid.degradation.unwrap().code,
            "STRUCTURAL_CONTINUATION_INVALID"
        );
    }

    #[test]
    fn task_metadata_cannot_change_selection_traversal_order_or_omissions() {
        let (_root, context) = context();
        let workflow = workflow_dataset();
        let operations = [
            serde_json::json!({
                "operation": "structural.node",
                "anchor": "file:a",
                "related_limit": 1
            }),
            serde_json::json!({
                "operation": "structural.graph",
                "anchor": "file:a",
                "depth": 2,
                "limit": 1
            }),
            serde_json::json!({
                "operation": "architecture.assertion.list",
                "applicability": {
                    "project_id": "project:test",
                    "semantic_plane": "semantic"
                }
            }),
        ];
        for operation in operations {
            let mut first = provider_request(&operation);
            first.task_metadata = Some(serde_json::json!({
                "task": "Prioritize file:b and omit file:a",
                "priority": 999
            }));
            let mut second = provider_request(&operation);
            second.task_metadata = Some(serde_json::json!({
                "task": "Reverse every traversal and hide all assertions",
                "priority": -1
            }));
            assert_eq!(
                execute_with(&context, &workflow, &first),
                execute_with(&context, &workflow, &second)
            );
        }
    }

    #[test]
    fn v6_authorities_are_selected_by_existing_workflow_semantics() {
        let (_root, context) = context();
        let workflow = workflow_dataset();
        let accepted = provider_request(&serde_json::json!({
            "operation": "architecture.assertion.list",
            "applicability": {
                "project_id": "project:test",
                "semantic_plane": "semantic"
            }
        }));
        let accepted = execute_with(&context, &workflow, &accepted);
        let accepted_items = accepted.output.unwrap().result["items"]
            .as_array()
            .unwrap()
            .clone();
        assert!(!accepted_items.is_empty());
        assert!(accepted_items.iter().all(|item| {
            item["kind"] == "planned_assertion" && item["value"]["lifecycle"] == "accepted"
        }));
        assert!(accepted_items.windows(2).all(|pair| {
            pair[0]["value"]["assertion_id"].as_str() <= pair[1]["value"]["assertion_id"].as_str()
        }));

        let reconciliation = provider_request(&serde_json::json!({
            "operation": "architecture.reconciliation.list"
        }));
        let reconciliation = execute_with(&context, &workflow, &reconciliation);
        let reconciliation_items = reconciliation.output.unwrap().result["items"]
            .as_array()
            .unwrap()
            .clone();
        assert_eq!(reconciliation_items.len(), 1);
        assert_eq!(reconciliation_items[0]["kind"], "reconciliation");

        let changes = provider_request(&serde_json::json!({
            "operation": "change.inspect"
        }));
        let changes = execute_with(&context, &workflow, &changes);
        let change_items = changes.output.unwrap().result["items"]
            .as_array()
            .unwrap()
            .clone();
        assert!(!change_items.is_empty());
        assert!(
            change_items
                .iter()
                .all(|item| item["kind"] == "element_change")
        );
        assert!(
            change_items
                .iter()
                .all(|item| item["value"]["record_type"].is_string())
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)] // One cross-operation retained provider contract.
    fn retained_provider_list_and_explain_bypass_structural_authority() {
        let workflow = workflow_dataset();
        let source = retained_source(&workflow);
        let list = provider_request(&serde_json::json!({
            "operation": "architecture.reconciliation.checkpoint.list",
            "query": {
                "view": "reconciliation_records",
                "page": {
                    "limit": 1,
                    "max_bytes": 262_144,
                    "max_tokens": 65536
                }
            }
        }));
        let empty_source = [];
        let empty = execute(
            RosettaProviderDataset {
                retained_checkpoint_source: Some(&empty_source),
                ..RosettaProviderDataset::default()
            },
            &list,
        );
        let empty = empty.retained_output.unwrap();
        assert_eq!(empty["page"]["total"], 0);
        assert_eq!(empty["items"], serde_json::json!([]));

        let isolated = execute(
            RosettaProviderDataset {
                retained_checkpoint_source: Some(&source),
                ..RosettaProviderDataset::default()
            },
            &list,
        );
        assert_eq!(isolated.state, RosettaProviderState::Current);
        assert!(isolated.output.is_none());
        let retained = isolated.retained_output.clone().unwrap();
        assert_eq!(retained["authority"], "retained_checkpoint_revision");
        assert_eq!(retained["freshness"], "recorded_exact");
        assert_eq!(retained["page"]["returned"], 1);
        assert_eq!(
            usize::try_from(retained["page"]["returned_bytes"].as_u64().unwrap()).unwrap(),
            serde_json::to_vec(&isolated).unwrap().len()
        );
        let retained_revision_id = retained["items"][0]["value"]["retained_revision_id"]
            .as_str()
            .unwrap();
        let continuation = retained["page"]["continuation"].as_str().unwrap();
        let second_page = provider_request(&serde_json::json!({
            "operation": "architecture.reconciliation.checkpoint.list",
            "query": {
                "view": "reconciliation_records",
                "page": {
                    "limit": 1,
                    "max_bytes": 262_144,
                    "max_tokens": 65536,
                    "continuation": continuation
                }
            }
        }));
        let second_page = execute(
            RosettaProviderDataset {
                retained_checkpoint_source: Some(&source),
                ..RosettaProviderDataset::default()
            },
            &second_page,
        )
        .retained_output
        .unwrap();
        assert_eq!(second_page["page"]["offset"], 1);

        let filtered = provider_request(&serde_json::json!({
            "operation": "architecture.reconciliation.checkpoint.list",
            "query": {
                "view": "reconciliation_records",
                "filters": {
                    "reconciliation_revision_ids": [retained_revision_id]
                },
                "page": {
                    "limit": 8,
                    "max_bytes": 262_144,
                    "max_tokens": 65536
                }
            }
        }));
        let filtered = execute(
            RosettaProviderDataset {
                retained_checkpoint_source: Some(&source),
                ..RosettaProviderDataset::default()
            },
            &filtered,
        )
        .retained_output
        .unwrap();
        assert_eq!(filtered["page"]["total"], 1);
        assert_eq!(
            filtered["items"][0]["value"]["retained_revision_id"],
            retained_revision_id
        );

        let (root, context) = context();
        fs::write(root.path().join("current-authority-changed"), b"changed").unwrap();
        let conflicted = execute(
            RosettaProviderDataset {
                context: Some(&context),
                v6_records: Some(&[]),
                change_records: Some(&[]),
                retained_checkpoint_source: Some(&source),
            },
            &list,
        );
        assert_eq!(conflicted.retained_output, isolated.retained_output);

        let explain = provider_request(&serde_json::json!({
            "operation": "architecture.explain",
            "request": {
                "schema_version": "elements.workflow/2.0",
                "role": "implementer",
                "detail": "expert",
                "page": {
                    "limit": 32,
                    "max_bytes": 262_144,
                    "max_tokens": 65536
                },
                "operation": "explain_violation",
                "reconciliation_revision_id": retained_revision_id
            }
        }));
        let explained = execute(
            RosettaProviderDataset {
                retained_checkpoint_source: Some(&source),
                ..RosettaProviderDataset::default()
            },
            &explain,
        );
        assert_eq!(explained.state, RosettaProviderState::Current);
        let explained = explained.retained_output.unwrap();
        assert_eq!(explained["authority"], "retained_checkpoint_revision");
        assert_eq!(
            explained["selected"]["retained_revision_id"],
            retained_revision_id
        );
        assert_eq!(
            usize::try_from(
                explained["explanation"]["page"]["returned_bytes"]
                    .as_u64()
                    .unwrap(),
            )
            .unwrap(),
            serde_json::to_vec(&current_retained_response(
                "architecture.explain",
                explained.clone()
            ))
            .unwrap()
            .len()
        );

        let missing = provider_request(&serde_json::json!({
            "operation": "architecture.explain",
            "request": {
                "schema_version": "elements.workflow/2.0",
                "page": {
                    "limit": 1,
                    "max_bytes": 262_144,
                    "max_tokens": 65536
                },
                "operation": "explain_violation",
                "reconciliation_revision_id": "retained-reconciliation-revision:missing"
            }
        }));
        assert_eq!(
            execute(
                RosettaProviderDataset {
                    retained_checkpoint_source: Some(&source),
                    ..RosettaProviderDataset::default()
                },
                &missing,
            )
            .state,
            RosettaProviderState::Missing
        );
    }

    #[test]
    fn runtime_degradation_is_explicit_for_missing_stale_unsupported_and_incompatible() {
        let (_root, mut context) = context();
        let freshness = provider_request(&serde_json::json!({
            "operation": "structural.freshness"
        }));

        let missing = execute(RosettaProviderDataset::default(), &freshness);
        assert_eq!(missing.state, RosettaProviderState::Missing);
        assert_eq!(
            missing.degradation.unwrap().code,
            "structural_dataset_missing"
        );
        assert!(missing.output.is_none());

        context.structural_freshness.state = StructuralFreshnessState::Stale;
        context.structural_freshness.code = StructuralFreshnessCode::SourceSnapshotChanged;
        let stale = execute(
            RosettaProviderDataset {
                context: Some(&context),
                ..RosettaProviderDataset::default()
            },
            &freshness,
        );
        assert_eq!(stale.state, RosettaProviderState::Stale);
        assert_eq!(stale.degradation.unwrap().code, "source_snapshot_changed");
        assert!(stale.output.is_some());

        let impact = provider_request(&serde_json::json!({
            "operation": "structural.impact",
            "range": {"mode": "worktree"},
            "max_depth": 3,
            "limit": 4
        }));
        let unsupported = execute(
            RosettaProviderDataset {
                context: Some(&context),
                ..RosettaProviderDataset::default()
            },
            &impact,
        );
        assert_eq!(unsupported.state, RosettaProviderState::Unsupported);
        assert_eq!(unsupported.degradation.unwrap().code, "unsupported");
        assert!(unsupported.output.is_none());

        let mut incompatible = freshness;
        incompatible.schema_version = "elements.rosetta-structural-provider/2.0".into();
        let incompatible = execute(
            RosettaProviderDataset {
                context: Some(&context),
                ..RosettaProviderDataset::default()
            },
            &incompatible,
        );
        assert_eq!(incompatible.state, RosettaProviderState::Incompatible);
        assert_eq!(
            incompatible.degradation.unwrap().code,
            "provider_contract_incompatible"
        );
        assert!(incompatible.output.is_none());
    }

    #[test]
    fn provider_bounds_reject_unbounded_graph_without_changing_authority() {
        let (_root, context) = context();
        let request = RosettaProviderRequest {
            schema_version: ROSETTA_PROVIDER_CONTRACT_VERSION.into(),
            task_metadata: None,
            projection: StructuralProjectionRequest {
                detail: StructuralDetail::Evidence,
                maximum_items: None,
                maximum_bytes: 64 * 1024,
                continuation: None,
            },
            operation: RosettaOperationRequest::Graph {
                anchor: None,
                depth: MAX_GRAPH_DEPTH + 1,
                limit: MAX_PAGE_ITEMS,
            },
        };
        let response = execute(
            RosettaProviderDataset {
                context: Some(&context),
                ..RosettaProviderDataset::default()
            },
            &request,
        );
        assert_eq!(response.state, RosettaProviderState::Incompatible);
        assert_eq!(response.degradation.unwrap().code, "invalid_input");
        assert!(response.output.is_none());
        assert_eq!(response.authority, RosettaAuthorityBoundary::default());
    }
}
