//! Long-lived, transport-adapted viewer session server.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, BufRead, Read, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, mpsc},
    time::Instant,
};

use elements_app::{
    DatasetContext, MachineError,
    change_ledger::{self, DEFAULT_CHANGE_LEDGER},
    change_provider::{self, DEFAULT_PROJECT_METADATA},
    freshness::{FreshnessOptions, assess},
    intent_migration,
    operation_registry::{self, OperationId, Transport},
    retained_reconciliation_checkpoint_query,
    robot_analysis::shortest_path_response,
    robot_graph::{GraphFilter, cycles_response, graph_page, hotspots_response},
    robot_impact::{ChangeMode, ChangeSource, GitChangeSource, ImpactService},
    robot_layers::{LayersOptions, layers},
    robot_plan::{PlanOptions, plan, plan_node},
    robot_read::{
        RobotFilter, filter_facets, filtered_ids, hierarchy, indexed_search_page, legacy_hierarchy,
        node, search_cancellable,
    },
    robot_reconcile::{IntentEvaluationOptions, reconciliation},
    scaffold::{self, ScaffoldOptions},
    session_cache::{BoundedLruCache, SnapshotBinding},
    structural_output::{
        StructuralDetail, StructuralProjectionRequest, project_structural_result_at_snapshot,
    },
    workflow_v6::{
        self, ArchitectureProjectionRow, V6ArchitectureEvaluator, WorkflowDataset, WorkflowItem,
        WorkflowRequest,
    },
};
use elements_schema::{
    ELEMENT_CHANGE_V2_SCHEMA_VERSION, ELEMENT_CHANGE_V3_SCHEMA_VERSION, ElementChangeId,
    ElementKind, IntentRecord, ReconciliationState, SnapshotWitness, V6Record,
};
use elements_session_protocol::{
    self as protocol, AnalysisParams, ArchitectureAssertionAuthority, ArchitectureAssertionItem,
    ArchitectureAssertionListParams, ArchitectureAssertionProjection, ArchitectureAssertionQuery,
    ArchitectureAssertionQueryResult, ArchitectureAssertionShowParams,
    ArchitectureReconciliationItem, ArchitectureReconciliationListParams,
    ArchitectureReconciliationListResult, CancelParams, HierarchyParams, InitializeParams,
    InitializeResult, Message, NodeParams, OpenParams, OpenResult, PeerInfo, ProgressEvent,
    RefreshCompleteEvent, RequestId, ResponseError, RetainedCheckpointListParams,
    RetainedCheckpointListResult, SearchParams, ServerCapabilities, StructuralOperationAlias,
    StructuralOperationCapability, V6WorkflowParams, V6WorkflowResult, Version, VersionRange,
    ViewParams, canonical_method, error_code, event, method,
};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const JSON_RPC: &str = "2.0";
const REQUEST_QUEUE_CAPACITY: usize = 64;
const REQUEST_QUEUE_MAX_BYTES: usize = protocol::MAX_FRAME_BYTES;
const MAX_REJECTED_REQUEST_ID_BYTES: usize = 1024;
const CANCELLATION_REGISTRY_CAPACITY: usize = 64;
const SESSION_READ_CACHE_MAX_ENTRIES: usize = 16;
const SESSION_READ_CACHE_MAX_BYTES: usize = 8 * 1024 * 1024;

fn v11_only_method_capability(name: &str) -> Option<&'static str> {
    match name {
        method::ELEMENT_CHANGE => Some("element_change_history"),
        method::PLAN_MIGRATION_AUDIT => Some("plan_migration_audit"),
        _ => None,
    }
}

fn v12_workflow_method(name: &str) -> Option<(&'static str, &'static str)> {
    match name {
        method::V6_PROPOSE_ARCHITECTURE => {
            Some(("propose_architecture", "workflows_v6.propose_architecture"))
        }
        method::V6_REVIEW_ARCHITECTURE_PROPOSAL => Some((
            "review_architecture_proposal",
            "workflows_v6.review_architecture_proposal",
        )),
        method::V6_RECONCILE => Some(("reconcile", "workflows_v6.reconcile")),
        method::V6_EXPLAIN_VIOLATION => {
            Some(("explain_violation", "workflows_v6.explain_violation"))
        }
        method::V6_SHOW_LENS => Some(("show_lens", "workflows_v6.show_lens")),
        _ => None,
    }
}

fn canonical_session_dispatch(operation: OperationId) -> Option<&'static str> {
    match operation {
        OperationId::ArchitectureAssertionList => {
            Some(canonical_method::ARCHITECTURE_ASSERTION_LIST)
        }
        OperationId::ArchitectureAssertionShow => {
            Some(canonical_method::ARCHITECTURE_ASSERTION_SHOW)
        }
        OperationId::ArchitectureIntentView => Some(canonical_method::ARCHITECTURE_INTENT_VIEW),
        OperationId::ArchitectureIntentDerive => Some(canonical_method::ARCHITECTURE_INTENT_DERIVE),
        OperationId::ArchitectureIntentPin => Some(canonical_method::ARCHITECTURE_INTENT_PIN),
        OperationId::ArchitectureIntentAccept => Some(canonical_method::ARCHITECTURE_INTENT_ACCEPT),
        OperationId::ArchitectureCorrespondenceResolve => {
            Some(canonical_method::ARCHITECTURE_CORRESPONDENCE_RESOLVE)
        }
        OperationId::ArchitectureCorrespondenceResolveBatch => {
            Some(canonical_method::ARCHITECTURE_CORRESPONDENCE_RESOLVE_BATCH)
        }
        OperationId::ArchitectureExplain => Some(canonical_method::ARCHITECTURE_EXPLAIN),
        OperationId::ArchitectureIntentSetAddRootPlan
        | OperationId::ArchitectureIntentSetReplacePlan
        | OperationId::ArchitectureAsBuiltBootstrapPlan
        | OperationId::ArchitectureAsBuiltProjection
        | OperationId::ArchitectureIntentSetTransactionApply
        | OperationId::ArchitectureIntentSetTransactionApprove
        | OperationId::ArchitectureIntentSetTransactionPlan => Some(operation.as_str()),
        OperationId::ArchitectureLensList => Some(method::V6_SHOW_LENS),
        OperationId::ArchitectureReconcile => Some(method::RECONCILE),
        OperationId::ArchitectureReconciliationCheckpointList => {
            Some(canonical_method::ARCHITECTURE_RECONCILIATION_CHECKPOINT_LIST)
        }
        OperationId::ArchitectureReconciliationList => {
            Some(canonical_method::ARCHITECTURE_RECONCILIATION_LIST)
        }
        OperationId::ChangeInspect => Some(method::ELEMENT_CHANGE),
        OperationId::SnapshotMigrateBulk => Some(canonical_method::SNAPSHOT_MIGRATE_BULK),
        OperationId::StructuralCycles => Some(method::CYCLES),
        OperationId::StructuralGraph => Some(method::GRAPH),
        OperationId::StructuralImpact => Some(method::IMPACT),
        OperationId::StructuralCurrent => Some(canonical_method::STRUCTURAL_CURRENT),
        OperationId::StructuralLayers => Some(method::LAYERS),
        OperationId::StructuralNode => Some(method::NODE),
        OperationId::StructuralScaffoldRefresh => Some(method::REFRESH),
        OperationId::StructuralSearch => Some(method::SEARCH),
        OperationId::StructuralSummary => Some(method::HIERARCHY),
        _ => None,
    }
}

fn canonical_session_operation(
    name: &str,
) -> Option<&'static operation_registry::OperationDescriptor> {
    let operation = operation_registry::operation(name)?;
    operation
        .transports
        .iter()
        .any(|binding| binding.transport == Transport::Session && binding.route == name)
        .then_some(operation)
}

fn session_operation(name: &str) -> Option<&'static operation_registry::OperationDescriptor> {
    canonical_session_operation(name).or_else(|| {
        operation_registry::compatibility_alias(Transport::Session, name)
            .map(|(operation, _)| operation)
    })
}

fn canonical_session_dispatch_method(name: &str) -> Option<&'static str> {
    canonical_session_operation(name).and_then(|operation| canonical_session_dispatch(operation.id))
}

fn session_dispatch_method(name: &str) -> &str {
    canonical_session_dispatch_method(name).unwrap_or(name)
}

fn structural_operation_capabilities() -> Vec<StructuralOperationCapability> {
    operation_registry::operations()
        .iter()
        .filter(|operation| !operation_registry::legacy_only_operation(operation.id))
        .filter_map(|operation| {
            canonical_session_dispatch(operation.id)?;
            let binding = operation
                .transports
                .iter()
                .find(|binding| binding.transport == Transport::Session)?;
            Some(StructuralOperationCapability {
                operation_id: operation.id.as_str().to_owned(),
                application_service: operation.application_service.as_str().to_owned(),
                input_contract: operation.input_contract.as_str().to_owned(),
                output_contract: operation.output_contract.as_str().to_owned(),
                mutability: operation.mutability.as_str().to_owned(),
                maximum_items: Some(operation.bounds.maximum_items),
                maximum_bytes: Some(operation.bounds.maximum_output_bytes),
                supports_continuation: operation.bounds.supports_continuation,
                freshness: operation.freshness.as_str().to_owned(),
                evidence: operation.evidence.as_str().to_owned(),
                canonical_transport: format!("session:{}", binding.route),
                aliases: operation
                    .compatibility_aliases
                    .iter()
                    .filter(|alias| alias.transport == Transport::Session)
                    .map(|alias| StructuralOperationAlias {
                        name: alias.spelling.to_owned(),
                        hidden: alias.hidden,
                        deprecated: alias.deprecated,
                    })
                    .collect(),
            })
        })
        .collect()
}

fn decode_v6_workflow_request(value: Value) -> Result<WorkflowRequest, MachineError> {
    serde_json::from_value(value).map_err(|error| {
        MachineError::new(
            elements_app::ErrorKind::InvalidInput,
            format!("invalid v6 workflow request: {error}"),
            false,
        )
        .with_detail("input_category", "workflow_request")
    })
}

fn missing_v6_workflow_authority(authority: &str) -> MachineError {
    MachineError::new(
        elements_app::ErrorKind::NotFound,
        format!("v6 workflow authority {authority:?} was not supplied"),
        true,
    )
    .with_detail("input_category", authority)
}

/// Reads one bounded Content-Length frame, returning `None` at clean EOF.
///
/// # Errors
/// Returns an I/O or invalid-data error for malformed, truncated, or oversized frames.
pub fn read_frame<R: BufRead>(reader: &mut R) -> io::Result<Option<Message>> {
    read_frame_sized(reader).map(|frame| frame.map(|(message, _)| message))
}

fn read_frame_sized<R: BufRead>(reader: &mut R) -> io::Result<Option<(Message, usize)>> {
    const MAX_HEADER_LINE_BYTES: usize = 8 * 1024;
    const MAX_HEADER_BYTES: usize = 64 * 1024;

    let mut length = None;
    let mut header_bytes = 0_usize;
    loop {
        let mut line = Vec::new();
        let mut bounded_line = Read::take(&mut *reader, (MAX_HEADER_LINE_BYTES + 1) as u64);
        let count = bounded_line.read_until(b'\n', &mut line)?;
        if count == 0 {
            return if length.is_none() {
                Ok(None)
            } else {
                Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "incomplete session header",
                ))
            };
        }
        if line.len() > MAX_HEADER_LINE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "session header line too large",
            ));
        }
        header_bytes = header_bytes.saturating_add(line.len());
        if header_bytes > MAX_HEADER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "session headers too large",
            ));
        }
        let line = std::str::from_utf8(&line)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        let line = line.trim_end_matches(['\r', '\n']);
        if line.is_empty() {
            break;
        }
        let (name, value) = line.split_once(':').ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "malformed session header")
        })?;
        if name.trim().eq_ignore_ascii_case("Content-Length") {
            length = Some(
                value
                    .trim()
                    .parse::<usize>()
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?,
            );
        }
    }
    let length = length
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing Content-Length"))?;
    if length > protocol::MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "session frame too large",
        ));
    }
    let mut payload = vec![0; length];
    reader.read_exact(&mut payload)?;
    serde_json::from_slice(&payload)
        .map(|message| Some((message, length)))
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

/// Writes and flushes one bounded Content-Length frame.
///
/// # Errors
/// Returns an I/O or serialization error when the frame cannot be emitted.
pub fn write_frame<W: Write>(writer: &mut W, message: &Message) -> io::Result<()> {
    let payload = serde_json::to_vec(message).map_err(io::Error::other)?;
    if payload.len() > protocol::MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "session frame too large",
        ));
    }
    write!(writer, "Content-Length: {}\r\n\r\n", payload.len())?;
    writer.write_all(&payload)?;
    writer.flush()
}

/// A sink that counts serialized bytes without retaining the serialized data.
struct CountingSink {
    bytes: usize,
}

impl Write for CountingSink {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.bytes = self
            .bytes
            .checked_add(buffer.len())
            .ok_or_else(|| io::Error::other("serialized JSON size overflow"))?;
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Count the canonical JSON re-encoding of decoded session parameters.
///
/// The count is deliberately taken from `serde_json`'s serializer rather than
/// from the request's source bytes. Whitespace and object-member spelling in
/// the incoming frame therefore do not affect the limit; the measured value
/// is the canonical `Value` representation the handler would consume.
fn canonical_session_params_size(params: &Value) -> io::Result<usize> {
    let mut sink = CountingSink { bytes: 0 };
    serde_json::to_writer(&mut sink, params).map_err(io::Error::other)?;
    Ok(sink.bytes)
}

fn session_operation_input_error(
    message: &Message,
    method_name: &str,
) -> io::Result<Option<MachineError>> {
    let Some(operation) = session_operation(method_name) else {
        return Ok(None);
    };
    let Some(params) = message.params.as_ref() else {
        return Ok(None);
    };
    let observed_bytes = canonical_session_params_size(params)?;
    let maximum_bytes = operation.bounds.maximum_input_bytes;
    if observed_bytes <= maximum_bytes {
        return Ok(None);
    }
    Ok(Some(
        MachineError::new(
            elements_app::ErrorKind::InvalidInput,
            "input exceeds the maximum byte limit",
            false,
        )
        .with_detail(
            "error_code",
            operation_registry::REQUEST_LIMIT_CONTRACT.oversize_error_code,
        )
        .with_detail("maximum_bytes", maximum_bytes.to_string())
        .with_detail("observed_bytes", observed_bytes.to_string())
        .with_detail("operation", operation.id.as_str()),
    ))
}

fn enforce_session_operation_input_bound(message: &Message, method_name: &str) -> io::Result<()> {
    if let Some(error) = session_operation_input_error(message, method_name)? {
        return Err(machine_io(error));
    }
    Ok(())
}

enum QueuedRequest {
    Admitted {
        message: Message,
        frame_bytes: usize,
    },
    Rejected {
        id: Option<RequestId>,
        error: MachineError,
    },
}

fn bounded_rejected_request_id(id: Option<RequestId>) -> Option<RequestId> {
    match id {
        Some(RequestId::String(value)) if value.len() > MAX_REJECTED_REQUEST_ID_BYTES => None,
        id => id,
    }
}

fn queue_saturated_error(maximum_bytes: usize, observed_bytes: usize) -> MachineError {
    MachineError::new(
        elements_app::ErrorKind::Internal,
        "session request queue byte budget exceeded",
        true,
    )
    .with_detail("error_code", "request_queue_full")
    .with_detail("maximum_bytes", maximum_bytes.to_string())
    .with_detail("observed_bytes", observed_bytes.to_string())
}

fn read_request_stream<R: BufRead>(
    reader: &mut R,
    sender: &mpsc::SyncSender<QueuedRequest>,
    cancelled: &Arc<Mutex<BTreeSet<RequestId>>>,
    pending: &Arc<Mutex<BTreeSet<RequestId>>>,
    queued_bytes: &Arc<Mutex<usize>>,
    maximum_queue_bytes: usize,
) -> io::Result<()> {
    while let Some((message, frame_bytes)) = read_frame_sized(reader)? {
        if message.method.as_deref() == Some(method::CANCEL)
            && let Ok(params) = parse::<CancelParams>(message.params.clone())
        {
            let is_pending = pending.lock().unwrap().contains(&params.id);
            let mut cancellations = cancelled.lock().unwrap();
            if is_pending || cancellations.len() < CANCELLATION_REGISTRY_CAPACITY {
                cancellations.insert(params.id);
            }
            continue;
        }

        let operation_error = message
            .method
            .as_deref()
            .map(|name| session_operation_input_error(&message, name))
            .transpose()?
            .flatten();
        let request_id = message.id.clone();
        let queued = if let Some(error) = operation_error {
            QueuedRequest::Rejected {
                id: bounded_rejected_request_id(request_id.clone()),
                error,
            }
        } else {
            let mut queued_bytes = queued_bytes.lock().unwrap();
            let observed_bytes = queued_bytes.saturating_add(frame_bytes);
            if observed_bytes <= maximum_queue_bytes {
                *queued_bytes = observed_bytes;
                QueuedRequest::Admitted {
                    message,
                    frame_bytes,
                }
            } else {
                QueuedRequest::Rejected {
                    id: bounded_rejected_request_id(request_id.clone()),
                    error: queue_saturated_error(maximum_queue_bytes, observed_bytes),
                }
            }
        };
        let pending_id = match &queued {
            QueuedRequest::Admitted { message, .. } => message.id.clone(),
            QueuedRequest::Rejected { id, .. } => id.clone(),
        };
        if let Some(id) = pending_id.as_ref() {
            pending.lock().unwrap().insert(id.clone());
        }
        if let Err(error) = sender.send(queued) {
            if let QueuedRequest::Admitted { frame_bytes, .. } = error.0 {
                let mut queued_bytes = queued_bytes.lock().unwrap();
                *queued_bytes = queued_bytes.saturating_sub(frame_bytes);
            }
            if let Some(id) = pending_id.as_ref() {
                pending.lock().unwrap().remove(id);
            }
            break;
        }
    }
    Ok(())
}

fn storage_role_diagnostics() -> Vec<protocol::Diagnostic> {
    use elements_app::storage_roles::StorageRole;

    let discovery = elements_app::storage_roles::storage_discovery_metadata();
    discovery
        .roles
        .into_iter()
        .map(|role| {
            let role_name = match role {
                StorageRole::AuthoredRetainedArchitecture => "authored_retained_architecture",
                StorageRole::WorkingOperationalIntent => "working_operational_intent",
                StorageRole::PersistentStructuralIdentity => "persistent_structural_identity",
                StorageRole::RegenerableObservedFacts => "regenerable_observed_facts",
                StorageRole::AppendOnlyHistory => "append_only_history",
            };
            let paths = discovery.canonical_artifacts.get(&role).map_or_else(
                || "(no canonical artifact)".into(),
                |values| values.join(", "),
            );
            protocol::Diagnostic {
                severity: "information".into(),
                code: format!("storage_role.{role_name}"),
                message: format!("{role_name}: {paths}"),
                node_id: None,
            }
        })
        .collect()
}

fn structural_cache_diagnostic(context: &DatasetContext) -> protocol::Diagnostic {
    use elements_app::structural_cache::{CacheErrorKind, DEFAULT_CACHE_PATH};

    let (state, message) = match context.selected_structural_cache() {
        Ok(Some(_)) => ("warm", "using the current derived structural cache"),
        Ok(None) if context.artifact_root.join(DEFAULT_CACHE_PATH).is_file() => (
            "stale",
            "derived structural cache is stale; using authoritative scaffold projections",
        ),
        Ok(None) => (
            "cold",
            "derived structural cache is absent; using authoritative scaffold projections",
        ),
        Err(error) => match error.kind() {
            CacheErrorKind::Incompatible => (
                "incompatible",
                "derived structural cache is incompatible; using authoritative scaffold projections",
            ),
            CacheErrorKind::Corrupt => (
                "corrupt",
                "derived structural cache is corrupt; using authoritative scaffold projections",
            ),
            CacheErrorKind::InvalidInput
            | CacheErrorKind::Unavailable
            | CacheErrorKind::Sqlite
            | CacheErrorKind::Io => (
                "unavailable",
                "derived structural cache is unavailable; using authoritative scaffold projections",
            ),
        },
    };
    protocol::Diagnostic {
        severity: "information".into(),
        code: format!("structural_cache.{state}"),
        message: message.into(),
        node_id: None,
    }
}

fn freshness_label(report: &elements_app::freshness::FreshnessReport) -> &'static str {
    use elements_app::freshness::{ArtifactKind, FreshnessState};

    report
        .artifacts
        .iter()
        .find(|artifact| artifact.kind == ArtifactKind::Scaffold)
        .map_or("unknown", |artifact| match artifact.freshness {
            FreshnessState::Current => "current",
            FreshnessState::Stale => "stale",
            FreshnessState::Missing => "missing",
            FreshnessState::Invalid => "incompatible",
            FreshnessState::Unknown => "unknown",
        })
}

const SESSION_PERFORMANCE_SCHEMA_VERSION: &str = "elements.session-performance/1.0";

fn elapsed_us(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX)
}

#[derive(serde::Serialize)]
struct SessionPerformanceRecord<'a> {
    schema_version: &'static str,
    method: &'a str,
    request_id: Option<RequestId>,
    stages_us: BTreeMap<&'a str, u64>,
    counts: BTreeMap<&'a str, usize>,
    total_us: u64,
}

struct NativeV6AuthorityCache {
    revision: u64,
    dataset: Arc<elements_app::change_provider::LoadedV6WorkflowDataset>,
    derived: Option<Arc<NativeV6DerivedState>>,
}

/// Owned lookup state for one immutable native-v6 authority revision.
///
/// The evaluator borrows the cached dataset and cannot itself be retained in
/// the session because that would make a self-referential cache. These maps
/// own the records needed by assertion list/show response attachment and keep
/// the stable-id aliases deterministic across requests.
struct NativeV6DerivedState {
    build_stages_us: BTreeMap<&'static str, u64>,
    source_content_witness: String,
    intent_set: Value,
    projection_rows: Vec<ArchitectureProjectionRow>,
    projection_row_indices_by_focus_id: BTreeMap<String, Vec<usize>>,
    raw_assertions_by_revision_id: BTreeMap<String, elements_schema::PlannedArchitectureAssertion>,
    assertion_revision_ids_by_id: BTreeMap<String, Vec<String>>,
    raw_observed_by_revision_id: BTreeMap<String, elements_schema::ObservedElementRecord>,
    observed_revision_ids_by_id: BTreeMap<String, Vec<String>>,
}

type NativeV6QueryState = (
    Arc<elements_app::change_provider::LoadedV6WorkflowDataset>,
    Arc<NativeV6DerivedState>,
    bool,
    bool,
    usize,
    u64,
    u64,
);

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct IntentSetDecisionParams {
    plan: elements_schema::IntentSetTransactionPlan,
    decision: elements_schema::IntentSetDecisionDisposition,
    actor: elements_schema::V6Identity,
    reason: String,
    decided_at: elements_schema::V6Identity,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct IntentSetApplyParams {
    plan: elements_schema::IntentSetTransactionPlan,
    actor: elements_schema::V6Identity,
    applied_at: elements_schema::V6Identity,
}

#[allow(clippy::struct_excessive_bools)] // Independent lifecycle and negotiated capability flags.
pub struct Server<W, P = io::Sink> {
    writer: W,
    performance_writer: Option<P>,
    working_directory: PathBuf,
    initialized: bool,
    negotiated_version: Option<Version>,
    shutdown: bool,
    session_id: Option<String>,
    revision: u64,
    context: Option<DatasetContext>,
    native_v6_cache: Option<NativeV6AuthorityCache>,
    structural_read_cache: BoundedLruCache<Value>,
    conventional_session: bool,
    cancelled: Arc<Mutex<BTreeSet<RequestId>>>,
    pending: Arc<Mutex<BTreeSet<RequestId>>>,
    progress_enabled: bool,
    invalidation_enabled: bool,
    progressive_hierarchy_enabled: bool,
    active_request_id: Option<RequestId>,
    active_operation: Option<String>,
}

impl<W: Write> Server<W, io::Sink> {
    pub fn new(writer: W, working_directory: PathBuf) -> Self {
        Self::with_optional_performance_writer(writer, working_directory, None)
    }
}

impl<W: Write, P: Write> Server<W, P> {
    /// Creates a server with opt-in machine-readable JSONL performance output.
    pub fn with_performance_writer(
        writer: W,
        working_directory: PathBuf,
        performance_writer: P,
    ) -> Self {
        Self::with_optional_performance_writer(writer, working_directory, Some(performance_writer))
    }

    fn with_optional_performance_writer(
        writer: W,
        working_directory: PathBuf,
        performance_writer: Option<P>,
    ) -> Self {
        Self {
            writer,
            performance_writer,
            working_directory,
            initialized: false,
            negotiated_version: None,
            shutdown: false,
            session_id: None,
            revision: 0,
            context: None,
            native_v6_cache: None,
            structural_read_cache: BoundedLruCache::new(
                SESSION_READ_CACHE_MAX_ENTRIES,
                SESSION_READ_CACHE_MAX_BYTES,
            ),
            conventional_session: false,
            cancelled: Arc::new(Mutex::new(BTreeSet::new())),
            pending: Arc::new(Mutex::new(BTreeSet::new())),
            progress_enabled: false,
            invalidation_enabled: false,
            progressive_hierarchy_enabled: false,
            active_request_id: None,
            active_operation: None,
        }
    }

    fn emit_performance(&mut self, record: &SessionPerformanceRecord<'_>) -> io::Result<()> {
        let Some(writer) = self.performance_writer.as_mut() else {
            return Ok(());
        };
        serde_json::to_writer(&mut *writer, record).map_err(io::Error::other)?;
        writer.write_all(b"\n")?;
        writer.flush()
    }

    /// Serves frames until `exit` or clean EOF.
    ///
    /// # Errors
    /// Returns an error only for transport failures; request failures, including operation-level
    /// `input_too_large` failures, are framed responses. Malformed frames and frames above the
    /// shared transport ceiling are fatal because their request identity cannot be trusted.
    ///
    /// # Panics
    /// Panics only if a session worker previously panicked while holding the cancellation registry.
    pub fn run<R: BufRead + Send>(&mut self, reader: &mut R) -> io::Result<()> {
        let (sender, receiver) = mpsc::sync_channel(REQUEST_QUEUE_CAPACITY);
        let cancelled = Arc::clone(&self.cancelled);
        let pending = Arc::clone(&self.pending);
        let queued_bytes = Arc::new(Mutex::new(0_usize));
        let reader_queued_bytes = Arc::clone(&queued_bytes);
        let read_error = Arc::new(Mutex::new(None));
        let reader_error = Arc::clone(&read_error);
        std::thread::scope(|scope| -> io::Result<()> {
            scope.spawn(move || {
                if let Err(error) = read_request_stream(
                    reader,
                    &sender,
                    &cancelled,
                    &pending,
                    &reader_queued_bytes,
                    REQUEST_QUEUE_MAX_BYTES,
                ) {
                    *reader_error.lock().unwrap() = Some(error);
                }
            });
            while let Ok(queued) = receiver.recv() {
                let (request_id, exit) = match queued {
                    QueuedRequest::Admitted {
                        message,
                        frame_bytes,
                    } => {
                        let mut queued_bytes = queued_bytes.lock().unwrap();
                        *queued_bytes = queued_bytes.saturating_sub(frame_bytes);
                        drop(queued_bytes);
                        let request_id = message.id.clone();
                        let exit = self.handle(message)?;
                        (request_id, exit)
                    }
                    QueuedRequest::Rejected { id, error } => {
                        if id
                            .as_ref()
                            .is_some_and(|id| self.cancelled.lock().unwrap().remove(id))
                        {
                            self.error(
                                id.clone(),
                                error_code::REQUEST_CANCELLED,
                                "request cancelled",
                                "request_cancelled",
                                true,
                                None,
                            )?;
                        } else {
                            self.error(
                                id.clone(),
                                error.code,
                                &error.message,
                                error.kind.as_str(),
                                error.recoverable,
                                Some(
                                    serde_json::to_value(&error.details)
                                        .map_err(io::Error::other)?,
                                ),
                            )?;
                        }
                        (id, false)
                    }
                };
                if let Some(id) = request_id.as_ref() {
                    self.pending.lock().unwrap().remove(id);
                }
                if exit {
                    break;
                }
            }
            Ok(())
        })?;
        if let Some(error) = read_error.lock().unwrap().take() {
            return Err(error);
        }
        Ok(())
    }

    fn handle(&mut self, message: Message) -> io::Result<bool> {
        let id = message.id.clone();
        self.active_request_id.clone_from(&id);
        self.active_operation.clone_from(&message.method);
        let outcome = self.handle_inner(message);
        self.active_request_id = None;
        self.active_operation = None;
        match outcome {
            Ok(exit) => Ok(exit),
            Err(error) => {
                let text = error.to_string();
                if let Some(payload) = text.strip_prefix("machine_error:")
                    && let Ok(value) = serde_json::from_str::<Value>(payload)
                {
                    let kind = value["kind"].as_str().unwrap_or("internal");
                    let retryable = value["retryable"].as_bool().unwrap_or(false);
                    let message = value["message"]
                        .as_str()
                        .unwrap_or("service request failed");
                    let code = value["code"]
                        .as_i64()
                        .and_then(|v| i32::try_from(v).ok())
                        .unwrap_or(error_code::INTERNAL_ERROR);
                    self.error(
                        id,
                        code,
                        message,
                        kind,
                        retryable,
                        value.get("details").cloned(),
                    )?;
                    return Ok(false);
                }
                let (code, kind, retryable) = if text == "request_cancelled" {
                    (error_code::REQUEST_CANCELLED, "request_cancelled", true)
                } else if text.starts_with("revision_conflict:") {
                    (error_code::REVISION_CONFLICT, "revision_conflict", true)
                } else if text.starts_with("invalid_session:") {
                    (error_code::INVALID_PARAMS, "invalid_session", false)
                } else {
                    match error.kind() {
                        io::ErrorKind::InvalidData => {
                            (error_code::INVALID_PARAMS, "invalid_params", false)
                        }
                        io::ErrorKind::NotConnected => {
                            (error_code::NOT_INITIALIZED, "session_not_open", false)
                        }
                        _ => (error_code::INTERNAL_ERROR, "internal_error", true),
                    }
                };
                if kind == "request_cancelled"
                    && let Some(request_id) = id.as_ref()
                {
                    self.cancelled.lock().unwrap().remove(request_id);
                }
                self.error(id, code, &error.to_string(), kind, retryable, None)?;
                Ok(false)
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    fn working_intent_session(&mut self, message: Message, route: &str) -> io::Result<()> {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Params {
            session_id: String,
            #[serde(default)]
            revision: u64,
            #[serde(default)]
            request: Option<Value>,
        }

        let params: Params = parse(message.params)?;
        self.require_session(&params.session_id)?;
        self.require_revision(params.revision)?;
        let root = self.context()?.repository_root.clone().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::Unsupported,
                "working intent requires a repository-backed session",
            )
        })?;
        let request = params
            .request
            .unwrap_or(Value::Object(serde_json::Map::default()));
        let value = match route {
            canonical_method::ARCHITECTURE_INTENT_VIEW => {
                let request = serde_json::from_value(request).map_err(|error| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("invalid working-intent view request: {error}"),
                    )
                })?;
                serde_json::to_value(
                    elements_app::working_intent_workflow::view(&root, &request)
                        .map_err(machine_io)?,
                )
            }
            canonical_method::ARCHITECTURE_INTENT_DERIVE => {
                let request = serde_json::from_value(request).map_err(|error| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("invalid working-intent derive request: {error}"),
                    )
                })?;
                serde_json::to_value(
                    elements_app::working_intent_workflow::derive(&root, &request)
                        .map_err(machine_io)?,
                )
            }
            canonical_method::ARCHITECTURE_INTENT_PIN => {
                let request = serde_json::from_value(request).map_err(|error| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("invalid working-intent pin request: {error}"),
                    )
                })?;
                serde_json::to_value(
                    elements_app::working_intent_workflow::pin(&root, &request)
                        .map_err(machine_io)?,
                )
            }
            canonical_method::ARCHITECTURE_INTENT_ACCEPT => {
                let request = serde_json::from_value(request).map_err(|error| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("invalid working-intent accept request: {error}"),
                    )
                })?;
                serde_json::to_value(
                    elements_app::working_intent_workflow::accept(&root, &request)
                        .map_err(machine_io)?,
                )
            }
            canonical_method::ARCHITECTURE_CORRESPONDENCE_RESOLVE => {
                let request = serde_json::from_value(request).map_err(|error| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("invalid working correspondence request: {error}"),
                    )
                })?;
                serde_json::to_value(
                    elements_app::working_intent_workflow::resolve(&root, &request)
                        .map_err(machine_io)?,
                )
            }
            canonical_method::ARCHITECTURE_CORRESPONDENCE_RESOLVE_BATCH => {
                let request = serde_json::from_value(request).map_err(|error| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("invalid working correspondence batch request: {error}"),
                    )
                })?;
                serde_json::to_value(
                    elements_app::working_intent_workflow::resolve_batch(&root, &request)
                        .map_err(machine_io)?,
                )
            }
            canonical_method::ARCHITECTURE_RECONCILE => {
                let request = serde_json::from_value(request).map_err(|error| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("invalid working-intent reconcile request: {error}"),
                    )
                })?;
                serde_json::to_value(
                    elements_app::working_intent_workflow::reconcile(&root, &request)
                        .map_err(machine_io)?,
                )
            }
            _ => unreachable!("unknown working-intent session route"),
        }
        .map_err(io::Error::other)?;
        self.result(
            message.id,
            json!({"revision": self.revision, "data": value}),
        )
    }

    #[allow(clippy::too_many_lines)] // Keeping the wire dispatch table together makes coverage auditable.
    fn handle_inner(&mut self, message: Message) -> io::Result<bool> {
        let Some(name) = message.method.as_deref() else {
            return Ok(false);
        };
        if name == method::EXIT {
            if self.shutdown {
                return Ok(true);
            }
            self.notify(
                event::DIAGNOSTICS,
                &protocol::DiagnosticsEvent {
                    session_id: self.session_id.clone().unwrap_or_default(),
                    revision: self.revision,
                    diagnostics: vec![protocol::Diagnostic {
                        severity: "error".into(),
                        code: "exit_before_shutdown".into(),
                        message: "exit requires a completed shutdown request".into(),
                        node_id: None,
                    }],
                },
            )?;
            return Ok(false);
        }
        if self.shutdown {
            self.error(
                message.id,
                error_code::INVALID_REQUEST,
                "server is shut down",
                "invalid_request",
                false,
                None,
            )?;
            return Ok(false);
        }
        if name == method::CANCEL {
            let params: CancelParams = parse(message.params)?;
            self.cancelled.lock().unwrap().insert(params.id);
            return Ok(false);
        }
        if name == method::INITIALIZE {
            if self.initialized {
                self.error(
                    message.id,
                    error_code::INVALID_REQUEST,
                    "initialize may only be called once",
                    "already_initialized",
                    false,
                    None,
                )?;
                return Ok(false);
            }
            return self.initialize(message).map(|()| false);
        }
        if !self.initialized {
            self.error(
                message.id,
                error_code::NOT_INITIALIZED,
                "initialize must be called first",
                "not_initialized",
                false,
                None,
            )?;
            return Ok(false);
        }
        if canonical_session_dispatch_method(name).is_some() && !self.supports_v12() {
            self.error(
                message.id,
                error_code::METHOD_NOT_FOUND,
                "canonical session method is unavailable for the negotiated protocol version",
                "unsupported_protocol_method",
                false,
                Some(json!({
                    "method": name,
                    "capability": "structural_operations",
                    "required_version": {"major": 1, "minor": 2},
                    "negotiated_version": self.negotiated_version,
                })),
            )?;
            return Ok(false);
        }
        let dispatch_name = session_dispatch_method(name);
        if let Some(capability) = v11_only_method_capability(dispatch_name)
            && !self.supports_v11()
        {
            self.error(
                message.id,
                error_code::METHOD_NOT_FOUND,
                "session method is unavailable for the negotiated protocol version",
                "unsupported_protocol_method",
                false,
                Some(json!({
                    "method": name,
                    "capability": capability,
                    "required_version": {"major": 1, "minor": 1},
                    "negotiated_version": self.negotiated_version,
                })),
            )?;
            return Ok(false);
        }
        if let Some((_, capability)) = v12_workflow_method(dispatch_name)
            && !self.supports_v12()
        {
            self.error(
                message.id,
                error_code::METHOD_NOT_FOUND,
                "session method is unavailable for the negotiated protocol version",
                "unsupported_protocol_method",
                false,
                Some(json!({
                    "method": name,
                    "capability": capability,
                    "required_version": {"major": 1, "minor": 2},
                    "negotiated_version": self.negotiated_version,
                })),
            )?;
            return Ok(false);
        }
        if message
            .id
            .as_ref()
            .is_some_and(|id| self.cancelled.lock().unwrap().remove(id))
        {
            self.error(
                message.id,
                error_code::REQUEST_CANCELLED,
                "request cancelled",
                "request_cancelled",
                true,
                None,
            )?;
            return Ok(false);
        }
        enforce_session_operation_input_bound(&message, name)?;
        let request_id = message.id.clone();
        match dispatch_name {
            method::OPEN => self.open(message)?,
            canonical_method::SNAPSHOT_MIGRATE_BULK => self.snapshot_migrate_bulk(message)?,
            canonical_method::ARCHITECTURE_ASSERTION_LIST => {
                self.native_architecture_assertion_list(message)?;
            }
            canonical_method::ARCHITECTURE_ASSERTION_SHOW => {
                self.native_architecture_assertion_show(message)?;
            }
            canonical_method::ARCHITECTURE_RECONCILIATION_LIST => {
                self.native_architecture_reconciliation_list(message)?;
            }
            canonical_method::ARCHITECTURE_RECONCILIATION_CHECKPOINT_LIST => {
                self.retained_checkpoint_list(message)?;
            }
            canonical_method::ARCHITECTURE_EXPLAIN => {
                self.retained_checkpoint_explain(message)?;
            }
            "architecture.intent_set.add_root.plan"
            | "architecture.intent_set.replace.plan"
            | "architecture.as_built.bootstrap.plan"
            | "architecture.as_built.projection"
            | "architecture.intent_set.transaction.apply"
            | "architecture.intent_set.transaction.approve"
            | "architecture.intent_set.transaction.plan" => {
                let method_name = dispatch_name.to_owned();
                self.intent_set_transaction(message, &method_name)?;
            }
            canonical_method::ARCHITECTURE_INTENT_VIEW
            | canonical_method::ARCHITECTURE_INTENT_DERIVE
            | canonical_method::ARCHITECTURE_INTENT_PIN
            | canonical_method::ARCHITECTURE_INTENT_ACCEPT
            | canonical_method::ARCHITECTURE_CORRESPONDENCE_RESOLVE
            | canonical_method::ARCHITECTURE_CORRESPONDENCE_RESOLVE_BATCH => {
                let method_name = dispatch_name.to_owned();
                self.working_intent_session(message, &method_name)?;
            }
            method::V6_PROPOSE_ARCHITECTURE
            | method::V6_REVIEW_ARCHITECTURE_PROPOSAL
            | method::V6_RECONCILE
            | method::V6_EXPLAIN_VIOLATION
            | method::V6_SHOW_LENS => {
                let method_name = dispatch_name.to_owned();
                self.v6_workflow(message, &method_name)?;
            }
            method::HIERARCHY => {
                let profile_started = Instant::now();
                let stage_started = Instant::now();
                let p: HierarchyParams = parse(message.params)?;
                self.require_session(&p.view.session_id)?;
                self.require_revision(p.view.revision)?;
                let parse_validate_us = elapsed_us(stage_started);
                let stage_started = Instant::now();
                let context = self.context()?;
                let model_nodes = context.model.elements().count();
                let model_dependencies = context.model.dependencies().count();
                let context_us = elapsed_us(stage_started);
                let stage_started = Instant::now();
                let value = if self.progressive_hierarchy_enabled {
                    hierarchy(
                        context,
                        &filter(&p.view),
                        p.parent_id.as_deref(),
                        self.revision,
                        p.view.page.page_token.as_deref(),
                        p.view.page.page_size.map(|v| v as usize),
                    )
                } else {
                    legacy_hierarchy(
                        context,
                        &filter(&p.view),
                        p.view.page.page_token.as_deref(),
                        p.view.page.page_size.map(|v| v as usize),
                    )
                }
                .map_err(machine_io)?;
                let projection_us = elapsed_us(stage_started);
                let returned_items = value.items.len();
                let truncated = value.truncated;
                self.cancel_checkpoint(request_id.as_ref())?;
                let stage_started = Instant::now();
                self.result(message.id, json!({"revision": self.revision, "items": value.items, "next_page_token": value.next_page_token, "truncated": value.truncated}))?;
                let response_write_us = elapsed_us(stage_started);
                self.emit_performance(&SessionPerformanceRecord {
                    schema_version: SESSION_PERFORMANCE_SCHEMA_VERSION,
                    method: method::HIERARCHY,
                    request_id: request_id.clone(),
                    stages_us: BTreeMap::from([
                        ("parse_validate", parse_validate_us),
                        ("context", context_us),
                        ("projection", projection_us),
                        ("response_write", response_write_us),
                    ]),
                    counts: BTreeMap::from([
                        ("model_nodes", model_nodes),
                        ("model_dependencies", model_dependencies),
                        ("returned_items", returned_items),
                        ("truncated", usize::from(truncated)),
                    ]),
                    total_us: elapsed_us(profile_started),
                })?;
            }
            method::NODE => {
                let profile_started = Instant::now();
                let stage_started = Instant::now();
                let p: NodeParams = parse(message.params)?;
                self.require_session(&p.session_id)?;
                self.require_revision(p.revision)?;
                let parse_validate_us = elapsed_us(stage_started);
                let stage_started = Instant::now();
                let context = self.context()?;
                let model_nodes = context.model.elements().count();
                let model_dependencies = context.model.dependencies().count();
                let context_us = elapsed_us(stage_started);
                let stage_started = Instant::now();
                let value = node(
                    context,
                    &p.id,
                    &RobotFilter {
                        limit: Some(p.page.page_size.unwrap_or(200).clamp(1, 1000) as usize),
                        ..RobotFilter::default()
                    },
                )
                .map_err(machine_io)?;
                let projection_us = elapsed_us(stage_started);
                let dependency_items = value.dependencies.len();
                let reverse_dependency_items = value.reverse_dependencies.len();
                let child_items = value.children.len();
                self.cancel_checkpoint(request_id.as_ref())?;
                let stage_started = Instant::now();
                self.result(
                    message.id,
                    json!({"revision": self.revision, "data": value}),
                )?;
                let response_write_us = elapsed_us(stage_started);
                self.emit_performance(&SessionPerformanceRecord {
                    schema_version: SESSION_PERFORMANCE_SCHEMA_VERSION,
                    method: canonical_method::STRUCTURAL_NODE,
                    request_id: request_id.clone(),
                    stages_us: BTreeMap::from([
                        ("parse_validate", parse_validate_us),
                        ("context", context_us),
                        ("projection", projection_us),
                        ("response_write", response_write_us),
                    ]),
                    counts: BTreeMap::from([
                        ("model_nodes", model_nodes),
                        ("model_dependencies", model_dependencies),
                        ("dependencies", dependency_items),
                        ("reverse_dependencies", reverse_dependency_items),
                        ("children", child_items),
                    ]),
                    total_us: elapsed_us(profile_started),
                })?;
            }
            method::PLAN_HIERARCHY => {
                let v11 = self.supports_v11();
                let p: protocol::PlanHierarchyParams = parse(message.params)?;
                self.require_session(&p.session_id)?;
                self.require_revision(p.revision)?;
                let offset =
                    decode_offset_token("plan-hierarchy-v1:", p.page.page_token.as_deref())
                        .map_err(machine_io)?;
                let page_size = p.page.page_size.unwrap_or(200).clamp(1, 1000) as usize;
                let value = plan(
                    self.context()?,
                    &IntentEvaluationOptions {
                        repository: p.repository,
                        branch: p.branch,
                        profile: p.profile,
                        environment: p.environment,
                        changed_ids: BTreeSet::new(),
                    },
                    &PlanOptions {
                        offset,
                        limit: page_size,
                        parent_id: Some(p.parent_id.unwrap_or_default()),
                        lifecycle: parse_plan_filter(&p.lifecycle, "lifecycle")?,
                        specificity: parse_plan_filter(&p.specificity, "specificity")?,
                        mismatches_only: false,
                        actionable_only: p.actionable_only,
                    },
                )
                .map_err(machine_io)?;
                if offset > value.total {
                    return Err(machine_io(
                        MachineError::new(
                            elements_app::ErrorKind::InvalidInput,
                            "plan hierarchy page token is beyond the available nodes",
                            true,
                        )
                        .with_detail("page_token", p.page.page_token.unwrap_or_default()),
                    ));
                }
                let items = value
                    .nodes
                    .into_iter()
                    .map(|node| {
                        let mut item = json!({
                            "id": node.id,
                            "name": node.name,
                            "specificity": node.specificity,
                            "lifecycle": node.lifecycle,
                            "realization": node.realization,
                            "parent_id": node.parent_id,
                            "applicable": node.applicable,
                            "conformance": node.conformance,
                            "actionable": node.actionable,
                            "children": [],
                            "total_children": node.child_ids.len(),
                            "children_truncated": false
                        });
                        if v11 {
                            let object = item
                                .as_object_mut()
                                .expect("planned hierarchy item serializes as an object");
                            object.insert("plan_kind".into(), json!(node.plan_kind));
                            object.insert(
                                "current_revision_id".into(),
                                json!(
                                    node.current_revision
                                        .as_ref()
                                        .map_or("", |revision| revision.id.as_str())
                                ),
                            );
                            object.insert(
                                "content_witness".into(),
                                json!(
                                    node.current_revision
                                        .as_ref()
                                        .map_or("", |revision| revision.content_witness.as_str())
                                ),
                            );
                            object.insert("availability".into(), json!(node.availability));
                            object.insert(
                                "applicability_state".into(),
                                json!(node.applicability_state),
                            );
                            object.insert(
                                "primary_status".into(),
                                json!(
                                    node.primary_realization
                                        .as_ref()
                                        .map_or("", |primary| primary.status.as_str())
                                ),
                            );
                            object.insert(
                                "primary_observed_id".into(),
                                json!(
                                    node.primary_realization
                                        .as_ref()
                                        .map_or("", |primary| primary.observed_id.as_str())
                                ),
                            );
                        }
                        item
                    })
                    .collect::<Vec<_>>();
                self.cancel_checkpoint(request_id.as_ref())?;
                self.result(
                    message.id,
                    json!({"revision":self.revision,"status":value.status,"intent_set":value.intent_set,"items":items,"next_page_token":value.next_offset.map(|next|format!("plan-hierarchy-v1:{next}")),"truncated":value.truncated}),
                )?;
            }
            method::PLAN_NODE => {
                let v11 = self.supports_v11();
                let p: protocol::PlanNodeParams = parse(message.params)?;
                self.require_session(&p.session_id)?;
                self.require_revision(p.revision)?;
                let offset = decode_offset_token("plan-node-v1:", p.page.page_token.as_deref())
                    .map_err(machine_io)?;
                let page_size = p.page.page_size.unwrap_or(200).clamp(1, 1000) as usize;
                let mut value = plan_node(
                    self.context()?,
                    &IntentEvaluationOptions {
                        repository: p.repository,
                        branch: p.branch,
                        profile: p.profile,
                        environment: p.environment,
                        changed_ids: BTreeSet::new(),
                    },
                    &p.id,
                )
                .map_err(machine_io)?;
                let legacy_total = value
                    .node
                    .mappings
                    .len()
                    .max(value.node.child_ids.len())
                    .max(value.relationships.len());
                let total = if v11 {
                    legacy_total
                        .max(value.node.supporting_evidence.len())
                        .max(value.node.realization_work_refs.len())
                        .max(value.node.lifecycle_decisions.len())
                } else {
                    legacy_total
                };
                if offset > total {
                    return Err(machine_io(
                        MachineError::new(
                            elements_app::ErrorKind::InvalidInput,
                            "plan node page token is beyond the available detail",
                            true,
                        )
                        .with_detail("page_token", p.page.page_token.unwrap_or_default()),
                    ));
                }
                let end = offset.saturating_add(page_size);
                value.node.mappings = page_slice(value.node.mappings, offset, end);
                value.node.child_ids = page_slice(value.node.child_ids, offset, end);
                if v11 {
                    value.node.supporting_evidence =
                        page_slice(value.node.supporting_evidence, offset, end);
                    value.node.realization_work_refs =
                        page_slice(value.node.realization_work_refs, offset, end);
                    value.node.lifecycle_decisions =
                        page_slice(value.node.lifecycle_decisions, offset, end);
                }
                value.relationships = page_slice(value.relationships, offset, end);
                let intent_set = value.intent_set;
                let mut node = value.node;
                let mappings = std::mem::take(&mut node.mappings)
                    .into_iter()
                    .map(|mapping| {
                        let mechanism = mapping
                            .evidence
                            .first()
                            .map_or_else(|| "none".to_owned(), |evidence| evidence.kind.to_owned());
                        let ambiguous = mapping.status == "ambiguous";
                        json!({"id":mapping.id,"mechanism":mechanism,"requirement":mapping.requirement,"cardinality":mapping.cardinality,"status":mapping.status,"observed_ids":mapping.observed_ids,"unresolved_ids":[],"ambiguous":ambiguous,"evidence":mapping.evidence})
                    })
                    .collect::<Vec<_>>();
                let relationships =
                    serde_json::to_value(value.relationships).map_err(io::Error::other)?;
                let truncated = end < total;
                let data = if v11 {
                    let mut data = serde_json::to_value(&node).map_err(io::Error::other)?;
                    let object = data
                        .as_object_mut()
                        .expect("planned node projection serializes as an object");
                    object.insert("source".into(), Value::Null);
                    object.insert(
                        "applicability".into(),
                        json!({"state": node.applicability_state}),
                    );
                    object.insert("mappings".into(), Value::Array(mappings));
                    object.insert("relationships".into(), relationships);
                    object.insert("findings".into(), Value::Array(Vec::new()));
                    object.insert("truncated".into(), Value::Bool(truncated));
                    data
                } else {
                    json!({
                        "id": node.id,
                        "name": node.name,
                        "specificity": node.specificity,
                        "lifecycle": node.lifecycle,
                        "realization": node.realization,
                        "parent_id": node.parent_id,
                        "description": node.description,
                        "provenance": node.provenance,
                        "confidence": node.confidence,
                        "source": null,
                        "applicable": node.applicable,
                        "conformance": node.conformance,
                        "actionable": node.actionable,
                        "applicability": null,
                        "mappings": mappings,
                        "relationships": relationships,
                        "child_ids": node.child_ids,
                        "findings": [],
                        "truncated": truncated,
                    })
                };
                self.cancel_checkpoint(request_id.as_ref())?;
                self.result(
                    message.id,
                    json!({"revision":self.revision,"intent_set":intent_set,"data":data,"next_page_token":truncated.then(||format!("plan-node-v1:{end}"))}),
                )?;
            }
            method::ELEMENT_CHANGE => {
                let p: protocol::ElementChangeParams = parse(message.params)?;
                self.require_session(&p.session_id)?;
                self.require_revision(p.revision)?;
                let context = self.context()?;
                let ledger_path =
                    authoritative_path(context, p.change_ledger.as_deref(), DEFAULT_CHANGE_LEDGER);
                let change_id = ElementChangeId::new(&p.id).map_err(|error| {
                    machine_io(
                        MachineError::new(
                            elements_app::ErrorKind::InvalidInput,
                            format!("invalid Element change identity: {error}"),
                            false,
                        )
                        .with_detail("id", &p.id),
                    )
                })?;
                let mut inspection = change_ledger::inspect(&ledger_path, Some(&change_id), None)
                    .map_err(machine_io)?;
                let effective = inspection.effective_changes.pop().ok_or_else(|| {
                    machine_io(
                        MachineError::new(
                            elements_app::ErrorKind::NotFound,
                            "Element change does not exist",
                            true,
                        )
                        .with_detail("id", &p.id)
                        .with_detail("path", ledger_path.display().to_string()),
                    )
                })?;
                if !matches!(
                    effective.original.schema_version(),
                    ELEMENT_CHANGE_V2_SCHEMA_VERSION | ELEMENT_CHANGE_V3_SCHEMA_VERSION
                ) {
                    return Err(machine_io(
                        MachineError::new(
                            elements_app::ErrorKind::InvalidInput,
                            "Element change history view requires an elements.change/2.0 or elements.change/3.0 record",
                            false,
                        )
                        .with_detail("id", &p.id)
                        .with_detail("schema_version", effective.original.schema_version()),
                    ));
                }
                let original_record =
                    serde_json::to_value(&effective.original).map_err(io::Error::other)?;
                let effective_record =
                    serde_json::to_value(&effective.effective).map_err(io::Error::other)?;
                let applicability = effective_record["applicability"]["status"]
                    .as_str()
                    .unwrap_or("indeterminate")
                    .to_owned();
                if !p.project_id.is_empty()
                    && effective
                        .effective
                        .applicability()
                        .project_id
                        .as_ref()
                        .map(elements_schema::ProjectId::as_str)
                        != Some(p.project_id.as_str())
                {
                    return Err(machine_io(
                        MachineError::new(
                            elements_app::ErrorKind::InvalidInput,
                            "Element change does not apply to the requested project",
                            false,
                        )
                        .with_detail("id", &p.id)
                        .with_detail("project_id", &p.project_id)
                        .with_detail(
                            "record_project_id",
                            effective
                                .effective
                                .applicability()
                                .project_id
                                .as_ref()
                                .map_or("", elements_schema::ProjectId::as_str),
                        ),
                    ));
                }
                let availability = if effective.invalidated {
                    "invalidated"
                } else if effective.superseded_by.is_empty() {
                    "available"
                } else {
                    "superseded"
                };
                let anchors = effective
                    .original
                    .anchors()
                    .iter()
                    .map(|anchor| protocol::ElementChangeAnchorProjection {
                        observed_element_id: anchor.observed_element_id().as_str().to_owned(),
                        observed_state_witness: anchor.observed_state_witness().as_str().to_owned(),
                        planned_element_id: anchor
                            .planned_element_id()
                            .map_or_else(String::new, |id| id.as_str().to_owned()),
                        planned_element_revision_id: anchor
                            .planned_element_revision_id()
                            .map_or_else(String::new, |id| id.as_str().to_owned()),
                        realization_binding_revision_id: anchor
                            .realization_binding_revision_id()
                            .map_or_else(String::new, |id| id.as_str().to_owned()),
                    })
                    .collect();
                let bead_refs = effective
                    .original
                    .bead_refs()
                    .iter()
                    .map(|reference| {
                        let reference = reference.as_external();
                        protocol::ExternalReference {
                            reference_version: reference.reference_version().to_owned(),
                            provider: reference.provider().as_str().to_owned(),
                            record_kind: reference.record_kind().as_str().to_owned(),
                            native_id: reference.native_id().as_str().to_owned(),
                            project_id: reference
                                .project_id()
                                .map_or_else(String::new, |id| id.as_str().to_owned()),
                        }
                    })
                    .collect();
                let applicability_context = effective.effective.applicability().clone();
                let data = protocol::ElementChangeProjection {
                    schema_version: effective.original.schema_version().to_owned(),
                    id: effective.original.change_id().as_str().to_owned(),
                    revision: effective.original.revision(),
                    action: original_record["action"]
                        .as_str()
                        .unwrap_or_default()
                        .to_owned(),
                    reason: effective.original.reason().as_str().to_owned(),
                    provenance: original_record["provenance"]
                        .as_str()
                        .unwrap_or_default()
                        .to_owned(),
                    producer: effective.original.producer().as_str().to_owned(),
                    recorded_at: effective.original.recorded_at().as_str().to_owned(),
                    outcome: original_record["outcome"]
                        .as_str()
                        .unwrap_or_default()
                        .to_owned(),
                    content_witness: format!(
                        "sha256:{:x}",
                        Sha256::digest(
                            serde_json::to_vec(&effective.original).map_err(io::Error::other)?
                        )
                    ),
                    availability: availability.into(),
                    applicability,
                    applicability_context,
                    original_record,
                    effective_record,
                    anchors,
                    affected_observed_targets: effective
                        .original
                        .affected_observed_targets()
                        .to_vec(),
                    planned_assertion_anchors: effective
                        .original
                        .planned_assertion_anchors()
                        .to_vec(),
                    correspondence_anchors: effective.original.correspondence_anchors().to_vec(),
                    reconciliation_anchors: effective.original.reconciliation_anchors().to_vec(),
                    bead_refs,
                    bead_refs_semantics: "causal_change_metadata_only".to_owned(),
                    amendment_ids: effective
                        .amendment_ids
                        .iter()
                        .map(|id| id.as_str().to_owned())
                        .collect(),
                    superseded_by: effective
                        .superseded_by
                        .iter()
                        .map(|id| id.as_str().to_owned())
                        .collect(),
                    invalidated: effective.invalidated,
                    stale: effective.stale,
                };
                let source_content_witness = change_history_content_witness(&inspection.records)?;
                let offset = decode_change_inspect_token(
                    p.page.page_token.as_deref(),
                    &source_content_witness,
                    &p.id,
                )
                .map_err(machine_io)?;
                if offset > inspection.records.len() {
                    return Err(machine_io(
                        MachineError::new(
                            elements_app::ErrorKind::InvalidInput,
                            "Element change page token is beyond the available history",
                            true,
                        )
                        .with_detail("page_token", p.page.page_token.unwrap_or_default()),
                    ));
                }
                let page_size = native_assertion_page_size(p.page.page_size);
                let total_history_records = inspection.records.len();
                let end = offset.saturating_add(page_size).min(total_history_records);
                let truncated = end < total_history_records;
                let history_records = inspection
                    .records
                    .into_iter()
                    .skip(offset)
                    .take(page_size)
                    .map(|record| serde_json::to_value(record).map_err(io::Error::other))
                    .collect::<io::Result<Vec<_>>>()?;
                let next_page_token = truncated
                    .then(|| encode_change_inspect_token(&source_content_witness, &p.id, end));
                self.cancel_checkpoint(request_id.as_ref())?;
                self.result(
                    message.id,
                    serde_json::to_value(protocol::ElementChangeResult {
                        revision: self.revision,
                        source_path: ledger_path.display().to_string(),
                        source_content_witness,
                        data,
                        history_records,
                        total_history_records,
                        next_page_token,
                        truncated,
                    })
                    .map_err(io::Error::other)?,
                )?;
            }
            method::SEARCH => {
                let p: SearchParams = parse(message.params)?;
                self.require_session(&p.view.session_id)?;
                self.require_revision(p.view.revision)?;
                self.progress("search", "searching", 0, 1)?;
                let mut search_filter = filter(&p.view);
                let page_size = p.view.page.page_size.unwrap_or(200).clamp(1, 1000) as usize;
                let offset =
                    decode_search_token(p.view.page.page_token.as_deref()).map_err(machine_io)?;
                let cancellation = Arc::clone(&self.cancelled);
                let search_id = request_id.clone();
                self.cancel_checkpoint(request_id.as_ref())?;
                if let Some(value) = indexed_search_page(
                    self.context()?,
                    &p.query,
                    &search_filter,
                    offset as u64,
                    page_size,
                )
                .map_err(machine_io)?
                {
                    self.cancel_checkpoint(request_id.as_ref())?;
                    if offset > value.total_matches {
                        return Err(machine_io(
                            MachineError::new(
                                elements_app::ErrorKind::InvalidInput,
                                "search page token is beyond the available matches",
                                true,
                            )
                            .with_detail("page_token", p.view.page.page_token.unwrap_or_default()),
                        ));
                    }
                    let end = offset.saturating_add(value.results.len());
                    let truncated = end < value.total_matches;
                    self.result(
                        message.id,
                        json!({"revision": self.revision, "data": value, "next_page_token":truncated.then(||format!("search-v1:{end}")), "truncated":truncated}),
                    )?;
                } else {
                    search_filter.limit = None;
                    let mut value =
                        search_cancellable(self.context()?, &p.query, &search_filter, || {
                            search_id
                                .as_ref()
                                .is_some_and(|id| cancellation.lock().unwrap().contains(id))
                        })
                        .ok_or_else(|| {
                            io::Error::new(io::ErrorKind::Interrupted, "request_cancelled")
                        })?;
                    if offset > value.results.len() {
                        return Err(machine_io(
                            MachineError::new(
                                elements_app::ErrorKind::InvalidInput,
                                "search page token is beyond the available matches",
                                true,
                            )
                            .with_detail("page_token", p.view.page.page_token.unwrap_or_default()),
                        ));
                    }
                    let end = offset.saturating_add(page_size).min(value.results.len());
                    value.results = value.results.drain(offset..end).collect();
                    let truncated = end < value.total_matches;
                    self.cancel_checkpoint(request_id.as_ref())?;
                    self.result(
                        message.id,
                        json!({"revision": self.revision, "data": value, "next_page_token":truncated.then(||format!("search-v1:{end}")), "truncated":truncated}),
                    )?;
                }
                self.progress("search", "complete", 1, 1)?;
            }
            method::FILTERS => {
                let p: protocol::FilterParams = parse(message.params)?;
                self.require_session(&p.session_id)?;
                self.require_revision(p.revision)?;
                let value = filter_facets(self.context()?);
                let mut value = serde_json::to_value(value).map_err(io::Error::other)?;
                let mut truncated = false;
                for field in ["languages", "layers"] {
                    if let Some(values) = value.get_mut(field).and_then(Value::as_array_mut) {
                        truncated |= values.len() > 200;
                        values.truncate(200);
                    }
                }
                value["truncated"] = json!(truncated);
                self.cancel_checkpoint(request_id.as_ref())?;
                self.result(message.id, json!({"revision":self.revision,"data":value}))?;
            }
            method::GRAPH => {
                let p: protocol::GraphParams = parse(message.params)?;
                self.require_session(&p.view.session_id)?;
                self.require_revision(p.view.revision)?;
                {
                    let context = self.context()?;
                    let value = graph_page(
                        &context.model,
                        &graph_filter(&p.view, Some(context)),
                        p.root_id.as_deref(),
                        p.depth.unwrap_or(1).min(20) as usize,
                        0,
                        usize::MAX,
                    );
                    let authoritative = serde_json::to_value(&value).map_err(io::Error::other)?;
                    let max_page_items =
                        u32::try_from(operation_registry::MAX_PAGE_ITEMS).unwrap_or(u32::MAX);
                    let page_size = p
                        .view
                        .page
                        .page_size
                        .unwrap_or(max_page_items)
                        .clamp(1, max_page_items) as usize;
                    let mut query = p.clone();
                    query.view.page.page_token = None;
                    let query = serde_json::to_value(query).map_err(io::Error::other)?;
                    let projection =
                        elements_app::structural_output::project_structural_query_at_snapshot(
                            OperationId::StructuralGraph.as_str(),
                            &authoritative,
                            &context.structural_freshness,
                            &StructuralProjectionRequest {
                                detail: StructuralDetail::Concise,
                                maximum_items: Some(page_size),
                                maximum_bytes: operation_registry::operation(
                                    OperationId::StructuralGraph.as_str(),
                                )
                                .expect("registered structural.graph operation")
                                .bounds
                                .maximum_output_bytes,
                                continuation: p.view.page.page_token,
                            },
                            &structural_snapshot_binding(context),
                            &query,
                        )
                        .map_err(machine_io)?;
                    let boundary_node_ids = projection
                        .result
                        .get("page_boundary_node_ids")
                        .cloned()
                        .unwrap_or_else(|| json!([]));
                    let returned_nodes = projection.result["returned_nodes"]
                        .as_u64()
                        .unwrap_or_default();
                    let returned_edges = projection.result["returned_edges"]
                        .as_u64()
                        .unwrap_or_default();
                    let returned_containments = projection.result["returned_containments"]
                        .as_u64()
                        .unwrap_or_default();
                    self.cancel_checkpoint(request_id.as_ref())?;
                    self.result(
                        message.id,
                        json!({
                            "revision": self.revision,
                            "data": projection.result,
                            "total_nodes": value.total_nodes,
                            "total_edges": value.total_edges,
                            "total_containments": value.total_containments,
                            "returned_nodes": returned_nodes,
                            "returned_edges": returned_edges,
                            "returned_containments": returned_containments,
                            "boundary_node_ids": boundary_node_ids,
                            "result_witness": projection.result_witness,
                            "next_page_token": projection.continuation,
                            "truncated": projection.bounds.truncated
                        }),
                    )?;
                }
            }
            method::GRAPH_PATH => {
                let p: protocol::PathParams = parse(message.params)?;
                self.require_session(&p.view.session_id)?;
                self.require_revision(p.view.revision)?;
                let value = shortest_path_response(self.context()?, &p.from_id, &p.to_id);
                let mut value = serde_json::to_value(value).map_err(io::Error::other)?;
                if let Some(path) = value.get_mut("path").and_then(Value::as_array_mut) {
                    let total = path.len();
                    path.truncate(200);
                    value["total_path_nodes"] = json!(total);
                    value["truncated"] = json!(total > 200);
                }
                self.cancel_checkpoint(request_id.as_ref())?;
                self.result(
                    message.id,
                    json!({"revision": self.revision, "data": value}),
                )?;
            }
            method::CYCLES => {
                let p: ViewParams = parse(message.params)?;
                self.require_session(&p.session_id)?;
                self.require_revision(p.revision)?;
                let value = cycles_response(
                    &self.context()?.model,
                    &graph_filter(&p, Some(self.context()?)),
                );
                let mut value = serde_json::to_value(value).map_err(io::Error::other)?;
                if let Some(cycles) = value.get_mut("cycles").and_then(Value::as_array_mut) {
                    for cycle in cycles {
                        if let Some(ids) = cycle.as_array_mut() {
                            ids.truncate(200);
                        }
                    }
                }
                let mut inner_truncated = false;
                if let Some(entries) = value.get_mut("cycle_entries").and_then(Value::as_array_mut)
                {
                    for entry in entries {
                        let total = entry["length"].as_u64().unwrap_or(0);
                        if let Some(ids) = entry.get_mut("node_ids").and_then(Value::as_array_mut) {
                            ids.truncate(200);
                        }
                        if let Some(nodes) = entry.get_mut("nodes").and_then(Value::as_array_mut) {
                            nodes.truncate(200);
                        }
                        entry["total_nodes"] = json!(total);
                        entry["truncated"] = json!(total > 200);
                        inner_truncated |= total > 200;
                    }
                }
                if inner_truncated {
                    value["truncated"] = Value::Bool(true);
                }
                self.cancel_checkpoint(request_id.as_ref())?;
                self.result(
                    message.id,
                    json!({"revision": self.revision, "data": value}),
                )?;
            }
            method::HOTSPOTS => {
                let p: ViewParams = parse(message.params)?;
                self.require_session(&p.session_id)?;
                self.require_revision(p.revision)?;
                let value = hotspots_response(
                    &self.context()?.model,
                    &graph_filter(&p, Some(self.context()?)),
                );
                self.cancel_checkpoint(request_id.as_ref())?;
                self.result(
                    message.id,
                    json!({"revision": self.revision, "data": value}),
                )?;
            }
            method::LAYERS => {
                let p: ViewParams = parse(message.params)?;
                self.require_session(&p.session_id)?;
                self.require_revision(p.revision)?;
                let page_size = p.page.page_size.unwrap_or(200).clamp(1, 1000) as usize;
                let kinds_truncated = p.kinds.len() > 200;
                let allowed_ids = filtered_ids(self.context()?, &filter(&p));
                let value = layers(
                    self.context()?,
                    &LayersOptions {
                        scope: p.scope,
                        kind_names: p.kinds.into_iter().take(200).collect(),
                        limit: Some(page_size),
                        allowed_ids: Some(allowed_ids),
                        ..LayersOptions::default()
                    },
                );
                let mut value = serde_json::to_value(value).map_err(io::Error::other)?;
                if kinds_truncated {
                    value["truncated"] = Value::Bool(true);
                    append_truncated_section(&mut value, "requested_kinds");
                }
                let layers_returned = value
                    .get_mut("layers")
                    .and_then(Value::as_array_mut)
                    .filter(|groups| groups.len() > page_size)
                    .map(|groups| {
                        groups.truncate(page_size);
                        groups.len()
                    });
                if let Some(layers_returned) = layers_returned {
                    value["truncated"] = Value::Bool(true);
                    value["layers_returned"] = json!(layers_returned);
                    value["layers_truncated"] = Value::Bool(true);
                    append_truncated_section(&mut value, "layers");
                }
                self.cancel_checkpoint(request_id.as_ref())?;
                self.result(
                    message.id,
                    json!({"revision": self.revision, "data": value}),
                )?;
            }
            method::REFRESH => self.refresh(message)?,
            method::SHUTDOWN => {
                self.shutdown = true;
                self.result(message.id, Value::Null)?;
            }
            method::IMPACT => {
                let p: protocol::ImpactQueryParams = parse(message.params)?;
                self.require_session(&p.session_id)?;
                self.require_revision(p.revision)?;
                let mode = match p.mode.as_str() {
                    "staged" => ChangeMode::Staged,
                    "ref_pair" => ChangeMode::RefPair {
                        base: p.base_ref.unwrap_or_else(|| "HEAD~1".into()),
                        head: p.head_ref.unwrap_or_else(|| "HEAD".into()),
                    },
                    _ => ChangeMode::Worktree,
                };
                self.progress("impact", "analyzing impact", 0, 1)?;
                let mut value = ImpactService::default()
                    .analyze(self.context()?, &mode, p.max_depth)
                    .map_err(machine_io)?;
                value.bound(200);
                self.cancel_checkpoint(request_id.as_ref())?;
                self.result(message.id, json!({"revision":self.revision,"data":value}))?;
                self.progress("impact", "complete", 1, 1)?;
            }
            canonical_method::STRUCTURAL_CURRENT => {
                let p: protocol::ViewParams = parse(message.params)?;
                self.require_session(&p.session_id)?;
                self.require_revision(p.revision)?;
                let root = self.context()?.repository_root.clone().ok_or_else(|| {
                    machine_io(MachineError::new(
                        elements_app::ErrorKind::Unsupported,
                        "current overlay requires an available Git worktree",
                        true,
                    ))
                })?;
                let changes = GitChangeSource
                    .changes(&root, &ChangeMode::Worktree)
                    .map_err(machine_io)?;
                let changed_paths = changes
                    .into_iter()
                    .flat_map(|change| {
                        std::iter::once(change.path)
                            .chain(change.old_path)
                            .collect::<Vec<_>>()
                    })
                    .collect::<BTreeSet<_>>();
                let languages = if p.language.is_empty() {
                    BTreeSet::new()
                } else {
                    BTreeSet::from([p.language.clone()])
                };
                let cache_key = structural_current_cache_key(
                    &p,
                    &changed_paths,
                    self.context()?
                        .structural_freshness
                        .current_witness
                        .as_deref(),
                );
                let overlay_value = if let Some(value) = self.structural_read_cache.get(&cache_key)
                {
                    value.clone()
                } else {
                    let context = self.context()?;
                    let overlay = elements_app::current_overlay::build_for_context(
                        context,
                        &ScaffoldOptions { languages },
                        &changed_paths,
                    )
                    .map_err(|error| {
                        machine_io(MachineError::new(
                            elements_app::ErrorKind::InvalidInput,
                            format!("build current overlay: {error}"),
                            true,
                        ))
                    })?;
                    let value = serde_json::to_value(overlay.document()).map_err(|error| {
                        machine_io(MachineError::new(
                            elements_app::ErrorKind::Internal,
                            format!("serialize current overlay: {error}"),
                            false,
                        ))
                    })?;
                    self.cancel_checkpoint(message.id.as_ref())?;
                    let bytes = serde_json::to_vec(&value).map_err(io::Error::other)?.len();
                    self.structural_read_cache
                        .insert(cache_key, value.clone(), bytes);
                    value
                };
                let context = self.context()?;
                let snapshot = structural_snapshot_binding(context);
                let projection = project_structural_result_at_snapshot(
                    OperationId::StructuralCurrent.as_str(),
                    &overlay_value,
                    &context.structural_freshness,
                    &StructuralProjectionRequest {
                        detail: StructuralDetail::Concise,
                        maximum_items: Some(p.page.page_size.map_or_else(
                            || {
                                operation_registry::operation(
                                    OperationId::StructuralCurrent.as_str(),
                                )
                                .expect("registered structural.current operation")
                                .bounds
                                .maximum_items
                            },
                            |size| size as usize,
                        )),
                        maximum_bytes: operation_registry::operation(
                            OperationId::StructuralCurrent.as_str(),
                        )
                        .expect("registered structural.current operation")
                        .bounds
                        .maximum_output_bytes,
                        continuation: p.page.page_token,
                    },
                    &snapshot,
                )
                .map_err(machine_io)?;
                self.cancel_checkpoint(message.id.as_ref())?;
                self.result(
                    message.id,
                    json!({"revision": self.revision, "data": projection}),
                )?;
            }
            method::RECONCILE => {
                if message
                    .params
                    .as_ref()
                    .is_some_and(|params| params.get("request").is_some())
                {
                    self.working_intent_session(message, canonical_method::ARCHITECTURE_RECONCILE)?;
                    return Ok(false);
                }
                let p: AnalysisParams = parse(message.params)?;
                self.require_session(&p.session_id)?;
                self.require_revision(p.revision)?;
                let options = IntentEvaluationOptions {
                    repository: p.repository,
                    branch: p.branch,
                    profile: p.profile,
                    environment: p.environment,
                    changed_ids: p.changed_ids.into_iter().collect(),
                };
                let value = reconciliation(self.context()?, &options).map_err(machine_io)?;
                let findings = value.result.findings;
                let (mut findings, status, intent_path) = (
                    serde_json::to_value(findings).map_err(io::Error::other)?,
                    value.status,
                    value.intent_path,
                );
                let total_findings = findings.as_array().map_or(0, Vec::len);
                let offset = decode_offset_token("analysis-v1:", p.page.page_token.as_deref())
                    .map_err(machine_io)?;
                if offset > total_findings {
                    return Err(machine_io(MachineError::new(
                        elements_app::ErrorKind::InvalidInput,
                        "analysis page token is beyond the available findings",
                        true,
                    )));
                }
                let page_size = p.page.page_size.unwrap_or(200).clamp(1, 1000) as usize;
                let end = offset.saturating_add(page_size).min(total_findings);
                if let Some(all) = findings.as_array_mut() {
                    *all = all.drain(offset..end).collect();
                    for finding in all.iter_mut() {
                        if finding.get("reason").is_none() {
                            finding["reason"] = Value::String(String::new());
                        }
                        if finding.get("planned_ids").is_none() {
                            finding["planned_ids"] = Value::Array(Vec::new());
                        }
                        if finding.get("observed_ids").is_none() {
                            finding["observed_ids"] = Value::Array(Vec::new());
                        }
                        if let Some(evidence) =
                            finding.get_mut("evidence").and_then(Value::as_array_mut)
                        {
                            let evidence_truncated = evidence.len() > 200;
                            evidence.truncate(200);
                            if evidence_truncated {
                                finding["evidence_truncated"] = Value::Bool(true);
                            }
                        }
                    }
                }
                let item_kind = "reconciliation_finding";
                let items = findings.as_array().into_iter().flatten().map(|finding| json!({"id":finding["id"],"kind":item_kind,"display_name":finding["message"],"data":finding})).collect::<Vec<_>>();
                let truncated = end < total_findings;
                self.cancel_checkpoint(request_id.as_ref())?;
                self.result(
                    message.id,
                    json!({"revision":self.revision,"status":status,"intent_path":intent_path,"findings":findings,"items":items,"total_findings":total_findings,"next_page_token":truncated.then(||format!("analysis-v1:{end}")),"truncated":truncated,"intent_scaffold_coverage":value.intent_scaffold_coverage}),
                )?;
            }
            method::PLAN_MIGRATION_AUDIT => {
                let p: protocol::PlanMigrationAuditParams = parse(message.params)?;
                self.require_session(&p.session_id)?;
                self.require_revision(p.revision)?;
                let context = self.context()?;
                let source_path = match p.intent_path.as_deref() {
                    Some(path) => bounded_authoritative_path(context, path).map_err(machine_io)?,
                    None => elements_app::robot_reconcile::intent_path(context),
                };
                let records = read_intent_records(&source_path).map_err(machine_io)?;
                let audit =
                    intent_migration::audit_v5(&context.model, &records).map_err(machine_io)?;
                let offset =
                    decode_offset_token("plan-migration-audit-v1:", p.page.page_token.as_deref())
                        .map_err(machine_io)?;
                if offset > audit.items.len() {
                    return Err(machine_io(
                        MachineError::new(
                            elements_app::ErrorKind::InvalidInput,
                            "plan migration audit page token is beyond the available items",
                            true,
                        )
                        .with_detail("page_token", p.page.page_token.unwrap_or_default()),
                    ));
                }
                let page_size = p.page.page_size.unwrap_or(200).clamp(1, 1000) as usize;
                let end = offset.saturating_add(page_size).min(audit.items.len());
                let items = audit.items[offset..end]
                    .iter()
                    .map(migration_audit_item)
                    .collect::<io::Result<Vec<_>>>()?;
                let truncated = end < audit.items.len();
                let counts = serde_json::from_value(
                    serde_json::to_value(audit.counts).map_err(io::Error::other)?,
                )
                .map_err(io::Error::other)?;
                self.cancel_checkpoint(request_id.as_ref())?;
                self.result(
                    message.id,
                    serde_json::to_value(protocol::PlanMigrationAuditResult {
                        revision: self.revision,
                        schema_version: audit.schema_version,
                        system_spec_version: audit.system_spec_version,
                        read_only: audit.read_only,
                        source_path: source_path.display().to_string(),
                        source_schema_versions: audit.source_schema_versions,
                        planned_record_count: audit.planned_record_count,
                        counts,
                        items,
                        next_page_token: truncated
                            .then(|| format!("plan-migration-audit-v1:{end}")),
                        truncated,
                    })
                    .map_err(io::Error::other)?,
                )?;
            }
            method::PROVENANCE => {
                let p: protocol::ProvenanceParams = parse(message.params)?;
                self.require_session(&p.node.session_id)?;
                self.require_revision(p.node.revision)?;
                let value = node(
                    self.context()?,
                    &p.node.id,
                    &RobotFilter {
                        limit: Some(1),
                        ..RobotFilter::default()
                    },
                )
                .map_err(machine_io)?;
                self.cancel_checkpoint(request_id.as_ref())?;
                let data = p
                    .field
                    .map_or(value.annotation_provenance.clone(), |field| {
                        value
                            .annotation_provenance
                            .get(&field)
                            .cloned()
                            .unwrap_or(Value::Null)
                    });
                self.result(message.id, json!({"revision":self.revision,"items":[{"id":p.node.id,"kind":"provenance","display_name":"annotation provenance","data":data}],"next_page_token":null,"truncated":false}))?;
            }
            _ => self.error(
                message.id,
                error_code::METHOD_NOT_FOUND,
                "unknown session method",
                "method_not_found",
                false,
                None,
            )?,
        }
        Ok(false)
    }

    fn initialize(&mut self, message: Message) -> io::Result<()> {
        let params: InitializeParams = parse(message.params)?;
        if params.protocol_name != protocol::PROTOCOL_NAME {
            return self.incompatible(message.id, params.supported_versions);
        }
        let Some(version) =
            protocol::negotiate(params.supported_versions, protocol::SUPPORTED_VERSIONS)
        else {
            return self.incompatible(message.id, params.supported_versions);
        };
        self.initialized = true;
        self.negotiated_version = Some(version);
        self.progress_enabled = params.capabilities.progress_events;
        self.invalidation_enabled = params.capabilities.invalidation_events;
        self.progressive_hierarchy_enabled = params.capabilities.progressive_hierarchy;
        if self.progress_enabled {
            self.notify(
                event::INITIALIZATION_PROGRESS,
                &ProgressEvent {
                    token: "initialize".into(),
                    message: Some("ready".into()),
                    current: Some(1),
                    total: Some(1),
                    session_id: self.session_id.clone(),
                    revision: self.session_id.as_ref().map(|_| self.revision),
                    request_id: self.active_request_id.clone(),
                    operation: self.active_operation.clone(),
                },
            )?;
        }
        let v11 = self.supports_v11();
        let v12 = self.supports_v12();
        self.result(
            message.id,
            serde_json::to_value(InitializeResult {
                protocol_name: protocol::PROTOCOL_NAME.into(),
                negotiated_version: version,
                server: PeerInfo {
                    name: "elements-rust".into(),
                    version: env!("CARGO_PKG_VERSION").into(),
                },
                capabilities: ServerCapabilities {
                    cancellation: true,
                    pagination: true,
                    refresh: true,
                    impact: true,
                    freshness: true,
                    reconciliation: true,
                    progressive_hierarchy: true,
                    element_change_history: v11,
                    projection_contracts: if v12 {
                        vec!["elements.structural-response/2.0".into()]
                    } else {
                        Vec::new()
                    },
                    structural_registry_version: if v12 {
                        operation_registry::REGISTRY_SCHEMA_VERSION.to_owned()
                    } else {
                        String::new()
                    },
                    structural_operations: if v12 {
                        structural_operation_capabilities()
                    } else {
                        Vec::new()
                    },
                },
            })
            .map_err(io::Error::other)?,
        )
    }

    fn incompatible(&mut self, id: Option<RequestId>, offered: VersionRange) -> io::Result<()> {
        self.error(
            id,
            error_code::INCOMPATIBLE_PROTOCOL,
            "no mutually supported protocol version",
            "incompatible_protocol",
            false,
            Some(json!({"offered": offered, "supported": protocol::SUPPORTED_VERSIONS})),
        )
    }

    fn supports_v11(&self) -> bool {
        self.negotiated_version
            .is_some_and(|version| version.major == 1 && version.minor >= 1)
    }

    fn supports_v12(&self) -> bool {
        self.negotiated_version
            .is_some_and(|version| version.major == 1 && version.minor >= 2)
    }

    fn v6_workflow(&mut self, message: Message, method_name: &str) -> io::Result<()> {
        let params: V6WorkflowParams = parse(message.params)?;
        self.require_session(&params.session_id)?;
        self.require_revision(params.revision)?;
        let (expected_operation, _) = v12_workflow_method(method_name).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "unknown v6 workflow method")
        })?;
        let actual_operation = params
            .request
            .get("operation")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if actual_operation != expected_operation {
            return Err(machine_io(
                MachineError::new(
                    elements_app::ErrorKind::InvalidInput,
                    "workflow method does not match request operation",
                    false,
                )
                .with_detail("method", method_name)
                .with_detail("expected_operation", expected_operation)
                .with_detail("actual_operation", actual_operation),
            ));
        }
        let request = decode_v6_workflow_request(params.request).map_err(machine_io)?;
        let dataset = match (params.v6_records, params.change_records) {
            (Some(architecture_values), Some(change_values)) => Arc::new(
                elements_app::change_provider::decode_v6_workflow_dataset(
                    &architecture_values,
                    &change_values,
                )
                .map_err(machine_io)?,
            ),
            (None, None) if method_name == method::V6_EXPLAIN_VIOLATION => {
                self.native_assertion_dataset(None).map_err(machine_io)?.0
            }
            (None, None | Some(_)) => {
                return Err(machine_io(missing_v6_workflow_authority("v6_records")));
            }
            (Some(_), None) => {
                return Err(machine_io(missing_v6_workflow_authority("change_records")));
            }
        };
        let response = workflow_v6::execute_dataset(
            WorkflowDataset {
                v6_records: &dataset.v6_records,
                change_records: &dataset.change_records,
            },
            &request,
        )
        .map_err(machine_io)?;
        self.cancel_checkpoint(message.id.as_ref())?;
        self.result(
            message.id,
            serde_json::to_value(V6WorkflowResult {
                revision: self.revision,
                data: serde_json::to_value(response).map_err(io::Error::other)?,
            })
            .map_err(io::Error::other)?,
        )
    }

    #[allow(clippy::too_many_lines)]
    fn native_architecture_assertion_list(&mut self, message: Message) -> io::Result<()> {
        let profile_started = Instant::now();
        let request_id = message.id.clone();
        let stage_started = Instant::now();
        let params: ArchitectureAssertionListParams = parse(message.params)?;
        self.require_session(&params.session_id)?;
        self.require_revision(params.revision)?;
        let parse_validate_us = elapsed_us(stage_started);
        let stage_started = Instant::now();
        let (
            dataset,
            derived,
            authority_cache_hit,
            derived_index_cache_hit,
            derived_index_builds,
            authority_load_us,
            derived_index_us,
        ) = self
            .native_assertion_query_state(params.authority.as_ref())
            .map_err(machine_io)?;
        let v6_records = dataset.v6_records.len();
        let change_records = dataset.change_records.len();
        let authority_us = elapsed_us(stage_started);
        let stage_started = Instant::now();
        let source_content_witness = derived.source_content_witness.clone();
        let projection_cache_hit = params.applicability.is_none() && derived_index_cache_hit;
        let raw_assertion_count = derived.raw_assertions_by_revision_id.len();
        let raw_observed_count = derived.raw_observed_by_revision_id.len();
        let applicability_rows;
        let intent_set;
        let base_rows = if let Some(applicability) = params.applicability.as_ref() {
            let evaluator = V6ArchitectureEvaluator::new(WorkflowDataset {
                v6_records: &dataset.v6_records,
                change_records: &dataset.change_records,
            })
            .map_err(machine_io)?;
            intent_set =
                serde_json::to_value(evaluator.rooted_intent_set_report(Some(applicability)))
                    .map_err(io::Error::other)?;
            applicability_rows =
                native_projection_rows(&evaluator, &params.assertion_ids, Some(applicability));
            applicability_rows.iter().collect::<Vec<_>>()
        } else {
            intent_set = derived.intent_set.clone();
            derived.projection_rows.iter().collect::<Vec<_>>()
        };
        let rooted_only = params.assertion_ids.is_empty();
        let base_rows = base_rows
            .into_iter()
            .filter(|row| !rooted_only || native_rooted_projection_row_is_visible(row, &intent_set))
            .collect::<Vec<_>>();
        let indexed_focus = if params.assertion_ids.is_empty() {
            params.filters.parent_id.iter().cloned().collect::<Vec<_>>()
        } else {
            params.assertion_ids.clone()
        };
        let rows: Vec<&ArchitectureProjectionRow> = if params.applicability.is_none() {
            native_cached_projection_rows(&derived, &indexed_focus)
                .into_iter()
                .filter(|row| {
                    !rooted_only || native_rooted_projection_row_is_visible(row, &intent_set)
                })
                .collect()
        } else {
            base_rows.clone()
        };
        let candidate_rows = rows.len();
        let count_rows = if params.assertion_ids.is_empty() {
            base_rows.clone()
        } else {
            rows.clone()
        };
        let child_counts = native_child_counts_from_refs(
            &count_rows
                .iter()
                .copied()
                .filter(|row| native_assertion_row_matches_non_parent_filters(row, &params.filters))
                .collect::<Vec<_>>(),
        );
        let mut rows = rows
            .into_iter()
            .filter(|row| native_assertion_row_matches(row, &params.filters))
            .collect::<Vec<_>>();
        let matched_items = rows.len();
        let lightweight_matches = matched_items;
        let projection_us = elapsed_us(stage_started);
        let stage_started = Instant::now();
        let offset = decode_offset_token(
            "architecture-assertion-list-v1:",
            params.page.page_token.as_deref(),
        )
        .map_err(machine_io)?;
        let page_size = native_assertion_page_size(params.page.page_size);
        let (paged_rows, next_page_token, truncated) = page_native_assertion_rows(
            std::mem::take(&mut rows),
            offset,
            page_size,
            "architecture-assertion-list-v1:",
            params.page.page_token.as_deref(),
        )?;
        let items = native_projection_items_from_rows(
            paged_rows,
            &child_counts,
            &derived.raw_assertions_by_revision_id,
            &derived.raw_observed_by_revision_id,
        )?;
        let returned_items = items.len();
        let paging_us = elapsed_us(stage_started);
        self.cancel_checkpoint(message.id.as_ref())?;
        let stage_started = Instant::now();
        self.result(
            message.id,
            serde_json::to_value(ArchitectureAssertionQueryResult {
                revision: self.revision,
                data: ArchitectureAssertionQuery {
                    schema_version: protocol::ARCHITECTURE_ASSERTION_QUERY_SCHEMA_VERSION
                        .to_owned(),
                    authority: "native_v6".to_owned(),
                    source_content_witness,
                    intent_set: Some(intent_set),
                    items,
                },
                next_page_token,
                truncated,
            })
            .map_err(io::Error::other)?,
        )?;
        let response_write_us = elapsed_us(stage_started);
        self.emit_performance(&SessionPerformanceRecord {
            schema_version: SESSION_PERFORMANCE_SCHEMA_VERSION,
            method: canonical_method::ARCHITECTURE_ASSERTION_LIST,
            request_id,
            stages_us: BTreeMap::from([
                ("parse_validate", parse_validate_us),
                ("authority", authority_us),
                ("authority_load", authority_load_us),
                ("derived_index", derived_index_us),
                (
                    "derived_evaluator",
                    derived_index_builds as u64 * derived.build_stages_us["evaluator"],
                ),
                (
                    "derived_projection",
                    derived_index_builds as u64 * derived.build_stages_us["projection"],
                ),
                (
                    "derived_lookup_indices",
                    derived_index_builds as u64 * derived.build_stages_us["lookup_indices"],
                ),
                ("projection", projection_us),
                ("paging", paging_us),
                ("response_write", response_write_us),
            ]),
            counts: BTreeMap::from([
                ("v6_records", v6_records),
                ("change_records", change_records),
                ("raw_assertions", raw_assertion_count),
                ("raw_observed", raw_observed_count),
                ("authority_cache_hit", usize::from(authority_cache_hit)),
                (
                    "derived_index_cache_hit",
                    usize::from(derived_index_cache_hit),
                ),
                ("derived_index_builds", derived_index_builds),
                ("projection_cache_hit", usize::from(projection_cache_hit)),
                ("projection_candidates", candidate_rows),
                ("lightweight_matches", lightweight_matches),
                ("wire_items_materialized", returned_items),
                (
                    "assertion_id_aliases",
                    derived.assertion_revision_ids_by_id.len(),
                ),
                (
                    "observed_id_aliases",
                    derived.observed_revision_ids_by_id.len(),
                ),
                ("matched_items", matched_items),
                ("returned_items", returned_items),
                ("page_size", page_size),
                ("truncated", usize::from(truncated)),
            ]),
            total_us: elapsed_us(profile_started),
        })
    }

    #[allow(clippy::too_many_lines)]
    fn native_architecture_assertion_show(&mut self, message: Message) -> io::Result<()> {
        let profile_started = Instant::now();
        let request_id = message.id.clone();
        let stage_started = Instant::now();
        let params: ArchitectureAssertionShowParams = parse(message.params)?;
        self.require_session(&params.session_id)?;
        self.require_revision(params.revision)?;
        if params.id.trim().is_empty() {
            return Err(machine_io(MachineError::new(
                elements_app::ErrorKind::InvalidInput,
                "architecture assertion identity must not be blank",
                false,
            )));
        }
        let parse_validate_us = elapsed_us(stage_started);
        let stage_started = Instant::now();
        let (
            dataset,
            derived,
            authority_cache_hit,
            derived_index_cache_hit,
            derived_index_builds,
            authority_load_us,
            derived_index_us,
        ) = self
            .native_assertion_query_state(params.authority.as_ref())
            .map_err(machine_io)?;
        let lookup_candidates = native_show_lookup_candidates(&params.id, &derived);
        if lookup_candidates == 0 {
            return Err(machine_io(
                MachineError::new(
                    elements_app::ErrorKind::NotFound,
                    "native architecture assertion or observed row was not found",
                    false,
                )
                .with_detail("id", &params.id),
            ));
        }
        let v6_records = dataset.v6_records.len();
        let change_records = dataset.change_records.len();
        let authority_us = elapsed_us(stage_started);
        let stage_started = Instant::now();
        let source_content_witness = derived.source_content_witness.clone();
        let projection_cache_hit = params.applicability.is_none() && derived_index_cache_hit;
        let applicability_rows;
        let intent_set;
        let base_rows = if let Some(applicability) = params.applicability.as_ref() {
            let evaluator = V6ArchitectureEvaluator::new(WorkflowDataset {
                v6_records: &dataset.v6_records,
                change_records: &dataset.change_records,
            })
            .map_err(machine_io)?;
            intent_set =
                serde_json::to_value(evaluator.rooted_intent_set_report(Some(applicability)))
                    .map_err(io::Error::other)?;
            applicability_rows = native_projection_rows(
                &evaluator,
                std::slice::from_ref(&params.id),
                Some(applicability),
            );
            applicability_rows.iter().collect::<Vec<_>>()
        } else {
            intent_set = derived.intent_set.clone();
            derived.projection_rows.iter().collect::<Vec<_>>()
        };
        let base_rows = base_rows.into_iter().collect::<Vec<_>>();
        let rows: Vec<&ArchitectureProjectionRow> = if params.applicability.is_none() {
            native_cached_projection_rows(&derived, std::slice::from_ref(&params.id))
        } else {
            base_rows.clone()
        };
        if rows
            .iter()
            .any(|row| row.id == params.id && row.presentation_only)
        {
            return Err(machine_io(
                MachineError::new(
                    elements_app::ErrorKind::InvalidInput,
                    "presentation-only architecture rows cannot be focused",
                    false,
                )
                .with_detail("id", &params.id)
                .with_detail("presentation_kind", "level_skip_ellipsis"),
            ));
        }
        if rows.is_empty() {
            return Err(machine_io(
                MachineError::new(
                    elements_app::ErrorKind::NotFound,
                    "native architecture assertion or observed row was not found",
                    false,
                )
                .with_detail("id", &params.id),
            ));
        }
        let matched_items = rows.len();
        let child_counts = native_child_counts_from_refs(&rows);
        let projection_us = elapsed_us(stage_started);
        let stage_started = Instant::now();
        let offset = decode_offset_token(
            "architecture-assertion-show-v1:",
            params.page.page_token.as_deref(),
        )
        .map_err(machine_io)?;
        let page_size = native_assertion_page_size(params.page.page_size);
        let (paged_rows, next_page_token, truncated) = page_native_assertion_rows(
            rows,
            offset,
            page_size,
            "architecture-assertion-show-v1:",
            params.page.page_token.as_deref(),
        )?;
        let paged = native_projection_items_from_rows(
            paged_rows,
            &child_counts,
            &derived.raw_assertions_by_revision_id,
            &derived.raw_observed_by_revision_id,
        )?;
        let returned_items = paged.len();
        let paging_us = elapsed_us(stage_started);
        self.cancel_checkpoint(message.id.as_ref())?;
        let stage_started = Instant::now();
        self.result(
            message.id,
            serde_json::to_value(ArchitectureAssertionQueryResult {
                revision: self.revision,
                data: ArchitectureAssertionQuery {
                    schema_version: protocol::ARCHITECTURE_ASSERTION_QUERY_SCHEMA_VERSION
                        .to_owned(),
                    authority: "native_v6".to_owned(),
                    source_content_witness,
                    intent_set: Some(intent_set),
                    items: paged,
                },
                next_page_token,
                truncated,
            })
            .map_err(io::Error::other)?,
        )?;
        let response_write_us = elapsed_us(stage_started);
        self.emit_performance(&SessionPerformanceRecord {
            schema_version: SESSION_PERFORMANCE_SCHEMA_VERSION,
            method: canonical_method::ARCHITECTURE_ASSERTION_SHOW,
            request_id,
            stages_us: BTreeMap::from([
                ("parse_validate", parse_validate_us),
                ("authority", authority_us),
                ("authority_load", authority_load_us),
                ("derived_index", derived_index_us),
                (
                    "derived_evaluator",
                    derived_index_builds as u64 * derived.build_stages_us["evaluator"],
                ),
                (
                    "derived_projection",
                    derived_index_builds as u64 * derived.build_stages_us["projection"],
                ),
                (
                    "derived_lookup_indices",
                    derived_index_builds as u64 * derived.build_stages_us["lookup_indices"],
                ),
                ("projection", projection_us),
                ("paging", paging_us),
                ("response_write", response_write_us),
            ]),
            counts: BTreeMap::from([
                ("v6_records", v6_records),
                ("change_records", change_records),
                ("authority_cache_hit", usize::from(authority_cache_hit)),
                (
                    "derived_index_cache_hit",
                    usize::from(derived_index_cache_hit),
                ),
                ("derived_index_builds", derived_index_builds),
                ("projection_cache_hit", usize::from(projection_cache_hit)),
                ("lookup_candidates", lookup_candidates),
                ("projection_candidates", matched_items),
                ("wire_items_materialized", returned_items),
                (
                    "assertion_id_aliases",
                    derived.assertion_revision_ids_by_id.len(),
                ),
                (
                    "observed_id_aliases",
                    derived.observed_revision_ids_by_id.len(),
                ),
                ("matched_items", matched_items),
                ("returned_items", returned_items),
                ("page_size", page_size),
                ("truncated", usize::from(truncated)),
            ]),
            total_us: elapsed_us(profile_started),
        })
    }

    fn native_architecture_reconciliation_list(&mut self, message: Message) -> io::Result<()> {
        let params: ArchitectureReconciliationListParams = parse(message.params)?;
        self.require_session(&params.session_id)?;
        self.require_revision(params.revision)?;
        let (dataset, _) = self
            .native_assertion_dataset(params.authority.as_ref())
            .map_err(machine_io)?;
        let evaluator = V6ArchitectureEvaluator::new(WorkflowDataset {
            v6_records: &dataset.v6_records,
            change_records: &dataset.change_records,
        })
        .map_err(machine_io)?;
        let source_content_witness = evaluator.source_content_witness().to_owned();
        let mut items = dataset
            .v6_records
            .iter()
            .filter_map(|record| match record {
                V6Record::Reconciliation(record) => Some(record),
                _ => None,
            })
            .filter(|record| {
                (params.filters.revision_ids.is_empty()
                    || params
                        .filters
                        .revision_ids
                        .iter()
                        .any(|id| id == record.revision_id.as_str()))
                    && (params.filters.planned_assertion_revision_ids.is_empty()
                        || params
                            .filters
                            .planned_assertion_revision_ids
                            .iter()
                            .any(|id| id == record.planned_assertion_revision_id.as_str()))
                    && (params.filters.aspects.is_empty()
                        || params.filters.aspects.contains(&record.aspect))
                    && (params.filters.states.is_empty()
                        || params.filters.states.contains(&record.state))
            })
            .map(|record| ArchitectureReconciliationItem {
                record: record.clone(),
                hard_gate: matches!(
                    record.state,
                    ReconciliationState::Satisfied
                        | ReconciliationState::Missing
                        | ReconciliationState::Violated
                        | ReconciliationState::Ambiguous
                ),
                snapshot_state: native_reconciliation_snapshot_state(
                    &dataset.v6_records,
                    &record.snapshot,
                ),
                applicability_state: "not_requested".into(),
            })
            .collect::<Vec<_>>();
        items.sort_by(|left, right| {
            left.record
                .revision_id
                .as_str()
                .cmp(right.record.revision_id.as_str())
        });
        let offset = decode_offset_token(
            "architecture-reconciliation-list-v1:",
            params.page.page_token.as_deref(),
        )
        .map_err(machine_io)?;
        if offset > items.len() {
            return Err(machine_io(
                MachineError::new(
                    elements_app::ErrorKind::InvalidInput,
                    "architecture reconciliation page token is beyond the available rows",
                    true,
                )
                .with_detail("page_token", params.page.page_token.unwrap_or_default()),
            ));
        }
        let page_size = native_assertion_page_size(params.page.page_size);
        let end = offset.saturating_add(page_size).min(items.len());
        let truncated = end < items.len();
        let items = items.into_iter().skip(offset).take(page_size).collect();
        self.cancel_checkpoint(message.id.as_ref())?;
        self.result(
            message.id,
            serde_json::to_value(ArchitectureReconciliationListResult {
                revision: self.revision,
                authority: "native_v6".to_owned(),
                source_content_witness,
                items,
                next_page_token: truncated
                    .then(|| format!("architecture-reconciliation-list-v1:{end}")),
                truncated,
            })
            .map_err(io::Error::other)?,
        )
    }

    fn retained_checkpoint_list(&mut self, message: Message) -> io::Result<()> {
        let params: RetainedCheckpointListParams = parse(message.params)?;
        self.require_session(&params.session_id)?;
        self.require_revision(params.revision)?;
        let repository_root = self.retained_checkpoint_repository_root()?;
        let mut data = retained_reconciliation_checkpoint_query::query_retained_checkpoints(
            &repository_root,
            &params.query,
        )
        .map_err(machine_io)?;
        let data_bytes = serde_json::to_vec(&data).map_err(io::Error::other)?.len();
        let wrapped_bytes = serde_json::to_vec(&RetainedCheckpointListResult {
            revision: self.revision,
            data: data.clone(),
        })
        .map_err(io::Error::other)?
        .len();
        retained_reconciliation_checkpoint_query::enforce_query_envelope_overhead(
            &mut data,
            &params.query,
            wrapped_bytes.saturating_sub(data_bytes),
        )
        .map_err(machine_io)?;
        self.cancel_checkpoint(message.id.as_ref())?;
        self.result(
            message.id,
            serde_json::to_value(RetainedCheckpointListResult {
                revision: self.revision,
                data,
            })
            .map_err(io::Error::other)?,
        )
    }

    fn retained_checkpoint_explain(&mut self, message: Message) -> io::Result<()> {
        let params: V6WorkflowParams = parse(message.params)?;
        self.require_session(&params.session_id)?;
        self.require_revision(params.revision)?;
        if params.v6_records.is_some() || params.change_records.is_some() {
            return Err(machine_io(
                MachineError::new(
                    elements_app::ErrorKind::InvalidInput,
                    "canonical architecture.explain accepts only retained checkpoint authority",
                    false,
                )
                .with_detail("selected_authority", "retained_checkpoint_revision"),
            ));
        }
        let request = decode_v6_workflow_request(params.request).map_err(machine_io)?;
        if !matches!(
            &request.operation,
            workflow_v6::WorkflowOperationRequest::ExplainViolation { .. }
        ) {
            return Err(machine_io(MachineError::new(
                elements_app::ErrorKind::InvalidInput,
                "architecture.explain requires an explain_violation request",
                false,
            )));
        }
        let repository_root = self.retained_checkpoint_repository_root()?;
        let mut data = retained_reconciliation_checkpoint_query::explain_retained_reconciliation(
            &repository_root,
            &request,
        )
        .map_err(machine_io)?;
        let data_value = serde_json::to_value(&data).map_err(io::Error::other)?;
        let data_bytes = serde_json::to_vec(&data_value)
            .map_err(io::Error::other)?
            .len();
        let wrapped_bytes = serde_json::to_vec(&V6WorkflowResult {
            revision: self.revision,
            data: data_value,
        })
        .map_err(io::Error::other)?
        .len();
        retained_reconciliation_checkpoint_query::enforce_explanation_envelope_overhead(
            &mut data,
            &request,
            wrapped_bytes.saturating_sub(data_bytes),
        )
        .map_err(machine_io)?;
        self.cancel_checkpoint(message.id.as_ref())?;
        self.result(
            message.id,
            serde_json::to_value(V6WorkflowResult {
                revision: self.revision,
                data: serde_json::to_value(data).map_err(io::Error::other)?,
            })
            .map_err(io::Error::other)?,
        )
    }

    fn intent_set_transaction(&mut self, message: Message, method: &str) -> io::Result<()> {
        let root = self.context()?.repository_root.clone().ok_or_else(|| {
            machine_io(MachineError::new(
                elements_app::ErrorKind::Unsupported,
                "intent-set transactions require a repository-backed session",
                true,
            ))
        })?;
        let value = match method {
            "architecture.intent_set.add_root.plan" => {
                let request = parse(message.params)?;
                serde_json::to_value(
                    elements_app::intent_set_add_root::plan_add_root(&root, &request)
                        .map_err(machine_io)?,
                )
            }
            "architecture.intent_set.replace.plan" => {
                let request = parse(message.params)?;
                serde_json::to_value(
                    elements_app::intent_set_replace::plan_replace(&root, &request)
                        .map_err(machine_io)?,
                )
            }
            "architecture.as_built.bootstrap.plan" => {
                let request = parse(message.params)?;
                serde_json::to_value(
                    elements_app::as_built_bootstrap::plan_as_built_bootstrap_request(
                        &root, &request,
                    )
                    .map_err(machine_io)?,
                )
            }
            "architecture.as_built.projection" => serde_json::to_value(
                elements_app::as_built_projection::project_as_built_baselines(&root)
                    .map_err(machine_io)?,
            ),
            "architecture.intent_set.transaction.plan" => {
                let plan: elements_schema::IntentSetTransactionPlan = parse(message.params)?;
                elements_app::intent_set_transaction_gate::retain_plan(&root, &plan)
                    .map_err(machine_io)?;
                serde_json::to_value(plan)
            }
            "architecture.intent_set.transaction.approve" => {
                let params: IntentSetDecisionParams = parse(message.params)?;
                serde_json::to_value(
                    elements_app::intent_set_transaction_gate::record_decision(
                        &root,
                        &params.plan,
                        elements_app::intent_set_transaction_gate::IntentSetDecisionInput {
                            decision: params.decision,
                            actor: params.actor,
                            reason: params.reason,
                            decided_at: params.decided_at,
                        },
                    )
                    .map_err(machine_io)?,
                )
            }
            "architecture.intent_set.transaction.apply" => {
                let params: IntentSetApplyParams = parse(message.params)?;
                serde_json::to_value(
                    elements_app::intent_set_transaction_gate::apply_approved(
                        &root,
                        &params.plan,
                        &elements_app::intent_set_transaction_gate::IntentSetApplyInput {
                            actor: params.actor,
                            applied_at: params.applied_at,
                        },
                    )
                    .map_err(machine_io)?,
                )
            }
            _ => unreachable!("intent-set dispatcher received an unknown method"),
        }
        .map_err(io::Error::other)?;
        self.result(message.id, value)
    }

    fn retained_checkpoint_repository_root(&self) -> io::Result<PathBuf> {
        self.context()?.repository_root.clone().ok_or_else(|| {
            machine_io(
                MachineError::new(
                    elements_app::ErrorKind::Unsupported,
                    "retained checkpoint authority requires a repository-backed session",
                    true,
                )
                .with_detail(
                    "selected_authority",
                    "canonical_retained_checkpoint_history",
                ),
            )
        })
    }

    fn native_assertion_dataset(
        &mut self,
        inline: Option<&ArchitectureAssertionAuthority>,
    ) -> Result<
        (
            Arc<elements_app::change_provider::LoadedV6WorkflowDataset>,
            bool,
        ),
        MachineError,
    > {
        if let Some(authority) = inline {
            return elements_app::change_provider::decode_v6_workflow_dataset(
                &authority.v6_records,
                &authority.change_records,
            )
            .map(Arc::new)
            .map(|dataset| (dataset, false));
        }
        if let Some(cache) = self
            .native_v6_cache
            .as_ref()
            .filter(|cache| cache.revision == self.revision)
        {
            return Ok((Arc::clone(&cache.dataset), true));
        }
        let context = self.context.as_ref().ok_or_else(|| {
            MachineError::new(
                elements_app::ErrorKind::Internal,
                "session repository authority is unavailable",
                true,
            )
        })?;
        let records_path = authoritative_path(
            context,
            None,
            elements_app::change_provider::DEFAULT_V6_RECORDS,
        );
        let observations_path = authoritative_path(
            context,
            None,
            elements_app::change_provider::DEFAULT_V6_OBSERVATIONS,
        );
        let change_path = authoritative_path(context, None, DEFAULT_CHANGE_LEDGER);
        let dataset = elements_app::change_provider::load_composed_v6_workflow_dataset(
            &records_path,
            &observations_path,
            &change_path,
        )?;
        let dataset = Arc::new(dataset);
        self.native_v6_cache = Some(NativeV6AuthorityCache {
            revision: self.revision,
            dataset: Arc::clone(&dataset),
            derived: None,
        });
        Ok((dataset, false))
    }

    fn native_assertion_query_state(
        &mut self,
        inline: Option<&ArchitectureAssertionAuthority>,
    ) -> Result<NativeV6QueryState, MachineError> {
        let stage_started = Instant::now();
        let (dataset, authority_cache_hit) = self.native_assertion_dataset(inline)?;
        let authority_load_us = elapsed_us(stage_started);
        let stage_started = Instant::now();
        if inline.is_some() {
            let derived = Arc::new(build_native_v6_derived_state(&dataset)?);
            return Ok((
                Arc::clone(&dataset),
                derived,
                false,
                false,
                1,
                authority_load_us,
                elapsed_us(stage_started),
            ));
        }

        let cache = self.native_v6_cache.as_mut().ok_or_else(|| {
            MachineError::new(
                elements_app::ErrorKind::Internal,
                "session repository authority cache is unavailable",
                true,
            )
        })?;
        if let Some(derived) = cache.derived.as_ref() {
            return Ok((
                dataset,
                Arc::clone(derived),
                authority_cache_hit,
                true,
                0,
                authority_load_us,
                elapsed_us(stage_started),
            ));
        }
        let derived = Arc::new(build_native_v6_derived_state(&dataset)?);
        cache.derived = Some(Arc::clone(&derived));
        Ok((
            dataset,
            derived,
            authority_cache_hit,
            false,
            1,
            authority_load_us,
            elapsed_us(stage_started),
        ))
    }

    fn snapshot_migrate_bulk(&mut self, message: Message) -> io::Result<()> {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Params {
            session_id: String,
            revision: u64,
            source_format: elements_schema::SnapshotMigrationSourceFormat,
            #[serde(default)]
            source_name: String,
            artifact_handle: elements_schema::BulkArtifactHandle,
            project_id: elements_schema::ProjectId,
            #[serde(default)]
            apply: bool,
        }

        let params: Params = parse(message.params)?;
        self.require_session(&params.session_id)?;
        self.require_revision(params.revision)?;
        let repository_root = self.context()?.repository_root.clone().ok_or_else(|| {
            machine_io(MachineError::new(
                elements_app::ErrorKind::Internal,
                "repository-backed session authority is unavailable",
                true,
            ))
        })?;
        let store_root = repository_root
            .join(elements_app::chunked_snapshot_store::DEFAULT_CHUNKED_SNAPSHOT_STORE);
        let bulk_store =
            elements_app::bulk_artifact::BulkArtifactStore::open(store_root.join("bulk-artifacts"))
                .map_err(machine_io)?;
        let request = elements_app::chunked_snapshot_migration::BulkMigrationRequest {
            source_format: params.source_format,
            source_name: if params.source_name.is_empty() {
                "session:bulk-artifact".into()
            } else {
                params.source_name
            },
            artifact_store: &bulk_store,
            artifact_handle: &params.artifact_handle,
            project_id: params.project_id,
        };
        let plan =
            elements_app::chunked_snapshot_migration::plan_bulk(&request).map_err(machine_io)?;
        let value = if params.apply {
            serde_json::to_value(
                elements_app::chunked_snapshot_migration::apply_bulk(
                    &store_root,
                    plan,
                    &bulk_store,
                    &params.artifact_handle,
                )
                .map_err(machine_io)?,
            )
            .map_err(io::Error::other)?
        } else {
            serde_json::to_value(plan).map_err(io::Error::other)?
        };
        self.result(
            message.id,
            json!({"revision": self.revision, "data": value}),
        )
    }

    fn open(&mut self, message: Message) -> io::Result<()> {
        let params: OpenParams = parse(message.params)?;
        self.progress("open", "opening repository projections", 0, 1)?;
        self.cancel_checkpoint(message.id.as_ref())?;
        let conventional = params.input.trim().is_empty();
        let context = if conventional {
            DatasetContext::discover_session(&self.working_directory)
        } else {
            DatasetContext::load(Some(Path::new(&params.input)), &self.working_directory)
        }
        .map_err(machine_io)?;
        let project_id = context
            .repository_root
            .as_ref()
            .map(|root| root.join(DEFAULT_PROJECT_METADATA))
            .filter(|path| path.exists())
            .map(|path| change_provider::load_project_metadata(&path))
            .transpose()
            .map_err(machine_io)?
            .map(|metadata| metadata.project_id().as_str().to_owned());
        if conventional {
            let repository_root = context.repository_root.as_ref().ok_or_else(|| {
                machine_io(MachineError::new(
                    elements_app::ErrorKind::Internal,
                    "repository-backed session authority is unavailable",
                    true,
                ))
            })?;
            elements_app::working_intent::WorkingIntentWorkspace::load(repository_root)
                .map_err(machine_io)?;
        }
        self.cancel_checkpoint(message.id.as_ref())?;
        self.context = Some(context);
        self.native_v6_cache = None;
        self.structural_read_cache.clear();
        self.conventional_session = conventional;
        self.revision += 1;
        let id = format!("session-{}", self.revision);
        self.session_id = Some(id.clone());
        self.result(
            message.id,
            serde_json::to_value(OpenResult {
                session_id: id.clone(),
                revision: self.revision,
                project_id,
            })
            .map_err(io::Error::other)?,
        )?;
        if self.invalidation_enabled {
            self.notify(
                event::MODEL_CHANGED,
                &protocol::RevisionEvent {
                    session_id: id.clone(),
                    revision: self.revision,
                },
            )?;
        }
        let mut diagnostics = storage_role_diagnostics();
        diagnostics.push(structural_cache_diagnostic(self.context()?));
        self.notify(
            event::DIAGNOSTICS,
            &protocol::DiagnosticsEvent {
                session_id: id.clone(),
                revision: self.revision,
                diagnostics,
            },
        )?;
        let report = assess(self.context()?, &FreshnessOptions::default());
        let fresh = report.current;
        let freshness = freshness_label(&report);
        self.notify(
            event::FRESHNESS_CHANGED,
            &json!({
                "session_id": id,
                "revision": self.revision,
                "fresh": fresh,
                "freshness": freshness,
                "report": report,
            }),
        )?;
        self.progress("open", "repository projections ready", 1, 1)
    }

    #[allow(clippy::too_many_lines)] // Keep the single explicit refresh transaction auditable.
    fn refresh(&mut self, message: Message) -> io::Result<()> {
        let params: protocol::RefreshParams = parse(message.params)?;
        self.require_session(&params.session_id)?;
        self.cancel_checkpoint(message.id.as_ref())?;
        self.progress("refresh", "generating deterministic scaffold", 0, 2)?;
        if !self.conventional_session {
            return Err(machine_io(
                MachineError::new(
                    elements_app::ErrorKind::Unsupported,
                    "explicit offline datasets are read-only; reopen by repository discovery before scaffold refresh",
                    true,
                )
                .with_detail("operation", operation_registry::OperationId::StructuralScaffoldRefresh.as_str()),
            ));
        }
        let context = self.context()?;
        let repository = context.repository_root.clone().ok_or_else(|| {
            machine_io(
                MachineError::new(
                    elements_app::ErrorKind::Unsupported,
                    "explicit scaffold refresh requires a discovered Git repository",
                    true,
                )
                .with_detail("dataset", context.dataset_path.display().to_string()),
            )
        })?;
        let dataset = context.dataset_path.clone();
        let lock_path = repository.join(".elements/elements.scaffold.refresh.lock");
        if let Some(parent) = lock_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let refresh_lock = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)?;
        refresh_lock.lock().map_err(|error| {
            machine_io(
                MachineError::new(
                    elements_app::ErrorKind::Internal,
                    format!("acquire scaffold refresh lock: {error}"),
                    true,
                )
                .with_detail("lock", lock_path.display().to_string()),
            )
        })?;
        let registry = repository.join(scaffold::DEFAULT_REGISTRY);
        let output =
            scaffold::generate_with_registry(&repository, &ScaffoldOptions::default(), &registry)
                .map_err(|error| {
                machine_io(
                    MachineError::new(
                        elements_app::ErrorKind::Internal,
                        format!("generate deterministic scaffold: {error}"),
                        true,
                    )
                    .with_detail("repository", repository.display().to_string())
                    .with_detail("registry", registry.display().to_string()),
                )
            })?;
        self.cancel_checkpoint(message.id.as_ref())?;
        scaffold::write_artifact(&output, &dataset).map_err(|error| {
            machine_io(
                MachineError::new(
                    elements_app::ErrorKind::Internal,
                    format!("persist deterministic scaffold: {error}"),
                    true,
                )
                .with_detail("dataset", dataset.display().to_string()),
            )
        })?;
        self.progress("refresh", "reopening refreshed scaffold", 1, 2)?;
        let refreshed = DatasetContext::load_with_repository(
            Some(&dataset),
            &self.working_directory,
            Some(&repository),
        )
        .map_err(machine_io)?;
        self.context = Some(refreshed);
        self.native_v6_cache = None;
        self.structural_read_cache.clear();
        self.revision += 1;
        let id = self.session_id.clone().unwrap_or_default();
        self.notify(
            event::DIAGNOSTICS,
            &protocol::DiagnosticsEvent {
                session_id: id.clone(),
                revision: self.revision,
                diagnostics: vec![structural_cache_diagnostic(self.context()?)],
            },
        )?;
        let report = assess(self.context()?, &FreshnessOptions::default());
        let fresh = report.current;
        let freshness = freshness_label(&report).to_owned();
        self.result(
            message.id,
            json!({"revision":self.revision,"fresh":fresh,"freshness":freshness,"report":report}),
        )?;
        if self.invalidation_enabled {
            self.notify(
                event::MODEL_CHANGED,
                &protocol::RevisionEvent {
                    session_id: id.clone(),
                    revision: self.revision,
                },
            )?;
            self.notify(event::FRESHNESS_CHANGED,&json!({"session_id":id,"revision":self.revision,"fresh":fresh,"freshness":freshness,"report":report}))?;
            if elements_app::robot_reconcile::intent_path(self.context()?).is_file() {
                let changed = protocol::RevisionEvent {
                    session_id: id.clone(),
                    revision: self.revision,
                };
                self.notify(event::RECONCILIATION_CHANGED, &changed)?;
            }
        }
        self.notify(
            event::REFRESH_COMPLETE,
            &RefreshCompleteEvent {
                session_id: id,
                revision: self.revision,
                fresh,
            },
        )?;
        self.progress("refresh", "complete", 2, 2)
    }

    fn progress(&mut self, token: &str, message: &str, current: u64, total: u64) -> io::Result<()> {
        if self.progress_enabled {
            self.notify(
                event::PROGRESS,
                &ProgressEvent {
                    token: token.into(),
                    message: Some(message.into()),
                    current: Some(current),
                    total: Some(total),
                    session_id: self.session_id.clone(),
                    revision: self.session_id.as_ref().map(|_| self.revision),
                    request_id: self.active_request_id.clone(),
                    operation: self.active_operation.clone(),
                },
            )?;
        }
        Ok(())
    }

    fn context(&self) -> io::Result<&DatasetContext> {
        self.context.as_ref().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotConnected,
                "session/open must be called first",
            )
        })
    }
    fn cancel_checkpoint(&self, id: Option<&RequestId>) -> io::Result<()> {
        if id.is_some_and(|id| self.cancelled.lock().unwrap().remove(id)) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "request_cancelled",
            ));
        }
        Ok(())
    }
    fn require_revision(&self, revision: u64) -> io::Result<()> {
        if revision != 0 && revision != self.revision {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "revision_conflict: requested revision is stale",
            ))
        } else {
            Ok(())
        }
    }
    fn require_session(&self, session_id: &str) -> io::Result<()> {
        if self.session_id.as_deref() == Some(session_id) {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid_session: session_id does not match the open session",
            ))
        }
    }
    fn result(&mut self, id: Option<RequestId>, value: Value) -> io::Result<()> {
        write_frame(
            &mut self.writer,
            &Message {
                jsonrpc: JSON_RPC.into(),
                id,
                method: None,
                params: None,
                result: Some(value),
                error: None,
            },
        )
    }
    fn notify<T: serde::Serialize>(&mut self, method: &str, params: &T) -> io::Result<()> {
        write_frame(
            &mut self.writer,
            &Message {
                jsonrpc: JSON_RPC.into(),
                id: None,
                method: Some(method.into()),
                params: Some(serde_json::to_value(params).map_err(io::Error::other)?),
                result: None,
                error: None,
            },
        )
    }
    fn error(
        &mut self,
        id: Option<RequestId>,
        code: i32,
        message: &str,
        kind: &str,
        retryable: bool,
        details: Option<Value>,
    ) -> io::Result<()> {
        write_frame(
            &mut self.writer,
            &Message {
                jsonrpc: JSON_RPC.into(),
                id,
                method: None,
                params: None,
                result: None,
                error: Some(ResponseError {
                    code,
                    message: message.into(),
                    data: Some(protocol::ErrorData {
                        kind: kind.into(),
                        retryable,
                        details,
                    }),
                }),
            },
        )
    }
}

fn append_truncated_section(value: &mut Value, section: &str) {
    let sections = value
        .as_object_mut()
        .expect("layer response serializes as an object")
        .entry("truncated_sections")
        .or_insert_with(|| Value::Array(Vec::new()));
    let sections = sections
        .as_array_mut()
        .expect("truncated_sections serializes as an array");
    if !sections.iter().any(|candidate| candidate == section) {
        sections.push(Value::String(section.to_owned()));
    }
}

fn build_native_v6_derived_state(
    dataset: &elements_app::change_provider::LoadedV6WorkflowDataset,
) -> Result<NativeV6DerivedState, MachineError> {
    let mut build_stages_us = BTreeMap::new();
    let stage_started = Instant::now();
    let evaluator = V6ArchitectureEvaluator::new(WorkflowDataset {
        v6_records: &dataset.v6_records,
        change_records: &dataset.change_records,
    })?;
    build_stages_us.insert("evaluator", elapsed_us(stage_started));
    let stage_started = Instant::now();
    let raw_assertions = native_raw_assertions(&evaluator);
    let raw_observed = native_raw_observed(&dataset.v6_records);
    build_stages_us.insert("raw_records", elapsed_us(stage_started));
    let stage_started = Instant::now();
    let projection_rows = native_projection_rows(&evaluator, &[], None);
    build_stages_us.insert("projection", elapsed_us(stage_started));
    let stage_started = Instant::now();
    let mut parent_by_assertion_id = BTreeMap::<String, String>::new();
    for row in &projection_rows {
        if let (Some(assertion), Some(parent)) = (row.assertion.as_ref(), row.parent_id.as_ref()) {
            parent_by_assertion_id.insert(assertion.assertion_id.clone(), parent.clone());
        }
    }
    let mut ancestors_by_assertion_id = BTreeMap::<String, BTreeSet<String>>::new();
    for assertion_id in parent_by_assertion_id.keys() {
        let mut cursor = assertion_id.as_str();
        let mut visiting = BTreeSet::new();
        while let Some(parent) = parent_by_assertion_id.get(cursor) {
            if !visiting.insert(cursor.to_owned()) {
                break;
            }
            ancestors_by_assertion_id
                .entry(assertion_id.clone())
                .or_default()
                .insert(parent.clone());
            cursor = parent;
        }
    }
    let mut projection_row_indices_by_focus_id = BTreeMap::<String, Vec<usize>>::new();
    for (index, row) in projection_rows.iter().enumerate() {
        let mut identities = BTreeSet::<&str>::from([row.id.as_str()]);
        if let Some(assertion) = row.assertion.as_ref() {
            identities.insert(assertion.assertion_id.as_str());
            identities.insert(assertion.revision_id.as_str());
        }
        if let Some(observed) = row.observed.as_ref() {
            identities.insert(observed.element_id.as_str());
            identities.insert(observed.revision_id.as_str());
        }
        if let Some(parent_id) = row.parent_id.as_deref() {
            identities.insert(parent_id);
        }
        if let Some(descendant_id) = row.descendant_id.as_deref() {
            identities.insert(descendant_id);
        }
        if let Some(assertion) = row.assertion.as_ref() {
            for (descendant_id, ancestors) in &ancestors_by_assertion_id {
                if ancestors.contains(&assertion.assertion_id) {
                    identities.insert(descendant_id);
                }
            }
        }
        for identity in identities {
            projection_row_indices_by_focus_id
                .entry(identity.to_owned())
                .or_default()
                .push(index);
        }
    }
    let mut assertion_revision_ids_by_id = BTreeMap::<String, Vec<String>>::new();
    for (revision_id, assertion) in &raw_assertions {
        assertion_revision_ids_by_id
            .entry(assertion.assertion_id.to_string())
            .or_default()
            .push(revision_id.clone());
    }
    let mut observed_revision_ids_by_id = BTreeMap::<String, Vec<String>>::new();
    for (revision_id, observed) in &raw_observed {
        observed_revision_ids_by_id
            .entry(observed.id.to_string())
            .or_default()
            .push(revision_id.clone());
    }
    build_stages_us.insert("lookup_indices", elapsed_us(stage_started));
    let stage_started = Instant::now();
    let intent_set = native_intent_set(&evaluator)?;
    build_stages_us.insert("intent_set", elapsed_us(stage_started));
    Ok(NativeV6DerivedState {
        build_stages_us,
        source_content_witness: evaluator.source_content_witness().to_owned(),
        intent_set,
        projection_rows,
        projection_row_indices_by_focus_id,
        raw_assertions_by_revision_id: raw_assertions,
        assertion_revision_ids_by_id,
        raw_observed_by_revision_id: raw_observed,
        observed_revision_ids_by_id,
    })
}

fn native_intent_set(evaluator: &V6ArchitectureEvaluator<'_>) -> Result<Value, MachineError> {
    serde_json::to_value(evaluator.rooted_intent_set_report(None)).map_err(|error| {
        MachineError::new(
            elements_app::ErrorKind::Internal,
            format!("serialize rooted intent-set profile: {error}"),
            false,
        )
    })
}

fn native_show_lookup_candidates(id: &str, derived: &NativeV6DerivedState) -> usize {
    derived
        .projection_row_indices_by_focus_id
        .get(id)
        .map_or(0, Vec::len)
}

fn native_raw_assertions(
    evaluator: &V6ArchitectureEvaluator<'_>,
) -> std::collections::BTreeMap<String, elements_schema::PlannedArchitectureAssertion> {
    evaluator
        .plan(&[], None)
        .into_iter()
        .filter_map(|item| match item {
            WorkflowItem::PlannedAssertion(assertion) => {
                Some((assertion.id.to_string(), assertion))
            }
            _ => None,
        })
        .collect()
}

fn native_raw_observed(
    records: &[elements_schema::V6Record],
) -> BTreeMap<String, elements_schema::ObservedElementRecord> {
    records
        .iter()
        .filter_map(|record| match record {
            elements_schema::V6Record::ObservedElement(value) => {
                Some((value.revision_id.to_string(), value.clone()))
            }
            _ => None,
        })
        .collect()
}

fn native_projection_rows(
    evaluator: &V6ArchitectureEvaluator<'_>,
    focus_ids: &[String],
    applicability: Option<&elements_schema::ApplicabilityContext>,
) -> Vec<ArchitectureProjectionRow> {
    evaluator
        .node(focus_ids, applicability)
        .into_iter()
        .filter_map(|item| match item {
            WorkflowItem::ArchitectureProjection(row) => Some(row),
            _ => None,
        })
        .collect()
}

fn native_assertion_row_matches(
    row: &ArchitectureProjectionRow,
    filters: &elements_session_protocol::ArchitectureAssertionFilters,
) -> bool {
    row.parent_id.as_deref() == filters.parent_id.as_deref()
        && native_assertion_row_matches_non_parent_filters(row, filters)
}

fn native_assertion_row_matches_non_parent_filters(
    row: &ArchitectureProjectionRow,
    filters: &elements_session_protocol::ArchitectureAssertionFilters,
) -> bool {
    (filters.lifecycle.is_empty()
        || row
            .lifecycle
            .is_some_and(|value| filters.lifecycle.contains(&value)))
        && (filters.presentation_kind.is_empty()
            || filters
                .presentation_kind
                .contains(&native_presentation_kind(row.presentation_kind)))
        && (filters.relationship_constraint.is_empty()
            || filters
                .relationship_constraint
                .contains(&native_relationship_constraint(row.relationship_constraint)))
        && (filters.evidence_state.is_empty()
            || filters.evidence_state.contains(&native_evidence_state(
                row.direct_conformance.evidence_state,
            ))
            || filters.evidence_state.contains(&native_evidence_state(
                row.aggregate_conformance.evidence_state,
            )))
}

/// Keep a concrete rooted authority on its active root-relative projection.
/// Invalid/rootless authorities intentionally retain rows for explicit
/// inspection, but the profile returned beside them makes the nonconformance
/// visible instead of allowing the rows to masquerade as an active flat set.
fn native_rooted_projection_row_is_visible(
    row: &ArchitectureProjectionRow,
    intent_set: &Value,
) -> bool {
    if intent_set["valid"] != Value::Bool(true) {
        return true;
    }
    let closure = intent_set["node_closure"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect::<BTreeSet<_>>();
    match row.presentation_kind {
        elements_app::workflow_v6::ArchitecturePresentationKind::PlannedConstituent => row
            .assertion
            .as_ref()
            .is_some_and(|assertion| closure.contains(assertion.assertion_id.as_str())),
        elements_app::workflow_v6::ArchitecturePresentationKind::PlannedConstraint
        | elements_app::workflow_v6::ArchitecturePresentationKind::LevelSkipEllipsis => row
            .parent_id
            .as_deref()
            .is_some_and(|parent| closure.contains(parent)),
        elements_app::workflow_v6::ArchitecturePresentationKind::UnplannedConstituent => true,
    }
}

fn native_cached_projection_rows<'a>(
    derived: &'a NativeV6DerivedState,
    focus_ids: &[String],
) -> Vec<&'a ArchitectureProjectionRow> {
    if focus_ids.is_empty() {
        return derived.projection_rows.iter().collect();
    }
    let indices = focus_ids
        .iter()
        .filter_map(|id| derived.projection_row_indices_by_focus_id.get(id))
        .flatten()
        .copied()
        .collect::<BTreeSet<_>>();
    indices
        .into_iter()
        .map(|index| &derived.projection_rows[index])
        .collect()
}

const fn native_presentation_kind(
    value: elements_app::workflow_v6::ArchitecturePresentationKind,
) -> elements_session_protocol::ArchitecturePresentationKind {
    match value {
        elements_app::workflow_v6::ArchitecturePresentationKind::PlannedConstituent => {
            elements_session_protocol::ArchitecturePresentationKind::PlannedConstituent
        }
        elements_app::workflow_v6::ArchitecturePresentationKind::PlannedConstraint => {
            elements_session_protocol::ArchitecturePresentationKind::PlannedConstraint
        }
        elements_app::workflow_v6::ArchitecturePresentationKind::UnplannedConstituent => {
            elements_session_protocol::ArchitecturePresentationKind::UnplannedConstituent
        }
        elements_app::workflow_v6::ArchitecturePresentationKind::LevelSkipEllipsis => {
            elements_session_protocol::ArchitecturePresentationKind::LevelSkipEllipsis
        }
    }
}

const fn native_relationship_constraint(
    value: elements_app::workflow_v6::ArchitectureRelationshipConstraint,
) -> elements_session_protocol::ArchitectureRelationshipConstraint {
    match value {
        elements_app::workflow_v6::ArchitectureRelationshipConstraint::Required => {
            elements_session_protocol::ArchitectureRelationshipConstraint::Required
        }
        elements_app::workflow_v6::ArchitectureRelationshipConstraint::Prohibited => {
            elements_session_protocol::ArchitectureRelationshipConstraint::Prohibited
        }
        elements_app::workflow_v6::ArchitectureRelationshipConstraint::Unconstrained => {
            elements_session_protocol::ArchitectureRelationshipConstraint::Unconstrained
        }
        elements_app::workflow_v6::ArchitectureRelationshipConstraint::NotApplicable => {
            elements_session_protocol::ArchitectureRelationshipConstraint::NotApplicable
        }
    }
}

const fn native_evidence_state(
    value: elements_app::workflow_v6::ArchitectureEvidenceState,
) -> elements_session_protocol::ArchitectureEvidenceState {
    match value {
        elements_app::workflow_v6::ArchitectureEvidenceState::ConfirmedPresent => {
            elements_session_protocol::ArchitectureEvidenceState::ConfirmedPresent
        }
        elements_app::workflow_v6::ArchitectureEvidenceState::ConfirmedAbsence => {
            elements_session_protocol::ArchitectureEvidenceState::ConfirmedAbsence
        }
        elements_app::workflow_v6::ArchitectureEvidenceState::Missing => {
            elements_session_protocol::ArchitectureEvidenceState::Missing
        }
        elements_app::workflow_v6::ArchitectureEvidenceState::Indeterminate => {
            elements_session_protocol::ArchitectureEvidenceState::Indeterminate
        }
        elements_app::workflow_v6::ArchitectureEvidenceState::Ambiguous => {
            elements_session_protocol::ArchitectureEvidenceState::Ambiguous
        }
        elements_app::workflow_v6::ArchitectureEvidenceState::Stale => {
            elements_session_protocol::ArchitectureEvidenceState::Stale
        }
        elements_app::workflow_v6::ArchitectureEvidenceState::NotApplicable => {
            elements_session_protocol::ArchitectureEvidenceState::NotApplicable
        }
        elements_app::workflow_v6::ArchitectureEvidenceState::NotEvaluated => {
            elements_session_protocol::ArchitectureEvidenceState::NotEvaluated
        }
        elements_app::workflow_v6::ArchitectureEvidenceState::Superseded => {
            elements_session_protocol::ArchitectureEvidenceState::Superseded
        }
    }
}

#[derive(Clone, Copy, Default)]
struct NativeChildCounts {
    total: usize,
    constituent: usize,
    constraint: usize,
}

fn native_child_counts_from_refs(
    rows: &[&ArchitectureProjectionRow],
) -> BTreeMap<String, NativeChildCounts> {
    rows.iter()
        .filter_map(|row| row.parent_id.as_ref().map(|parent_id| (parent_id, *row)))
        .fold(
            BTreeMap::<String, NativeChildCounts>::new(),
            |mut counts, (parent_id, row)| {
                let count = counts.entry(parent_id.clone()).or_default();
                count.total += 1;
                match row.presentation_kind {
                    elements_app::workflow_v6::ArchitecturePresentationKind::PlannedConstraint => {
                        count.constraint += 1;
                    }
                    elements_app::workflow_v6::ArchitecturePresentationKind::PlannedConstituent
                    | elements_app::workflow_v6::ArchitecturePresentationKind::UnplannedConstituent
                    | elements_app::workflow_v6::ArchitecturePresentationKind::LevelSkipEllipsis => {
                        count.constituent += 1;
                    }
                }
                counts
            },
        )
}

fn native_projection_items_from_rows(
    rows: Vec<&ArchitectureProjectionRow>,
    child_counts: &BTreeMap<String, NativeChildCounts>,
    raw_assertions: &BTreeMap<String, elements_schema::PlannedArchitectureAssertion>,
    raw_observed: &BTreeMap<String, elements_schema::ObservedElementRecord>,
) -> io::Result<Vec<ArchitectureAssertionItem>> {
    rows.into_iter()
        .map(|row| {
            let raw_assertion = row
                .assertion
                .as_ref()
                .and_then(|reference| raw_assertions.get(&reference.revision_id))
                .cloned();
            let raw_observed = row
                .observed
                .as_ref()
                .and_then(|reference| raw_observed.get(&reference.revision_id))
                .cloned();
            let projection = serde_json::from_value::<ArchitectureAssertionProjection>(
                serde_json::to_value(row).map_err(io::Error::other)?,
            )
            .map_err(io::Error::other)?;
            let child_counts = projection
                .assertion
                .as_ref()
                .and_then(|assertion| child_counts.get(&assertion.assertion_id))
                .copied()
                .unwrap_or_default();
            let mut projection = projection;
            projection.total_children = child_counts.total;
            projection.constituent_children = child_counts.constituent;
            projection.constraint_children = child_counts.constraint;
            projection.children_truncated = child_counts.total > 0;
            Ok(ArchitectureAssertionItem {
                raw_assertion,
                raw_observed,
                projection,
            })
        })
        .collect()
}

fn page_native_assertion_rows<'a>(
    items: Vec<&'a ArchitectureProjectionRow>,
    offset: usize,
    page_size: usize,
    token_prefix: &str,
    supplied_token: Option<&str>,
) -> io::Result<(Vec<&'a ArchitectureProjectionRow>, Option<String>, bool)> {
    if offset > items.len() {
        return Err(machine_io(
            MachineError::new(
                elements_app::ErrorKind::InvalidInput,
                "architecture assertion page token is beyond the available rows",
                true,
            )
            .with_detail("page_token", supplied_token.unwrap_or_default()),
        ));
    }
    let end = offset.saturating_add(page_size).min(items.len());
    let truncated = end < items.len();
    let page = items.into_iter().skip(offset).take(page_size).collect();
    Ok((
        page,
        truncated.then(|| format!("{token_prefix}{end}")),
        truncated,
    ))
}

fn native_assertion_page_size(requested: Option<u32>) -> usize {
    requested
        .and_then(|value| usize::try_from(value).ok())
        .unwrap_or(operation_registry::MAX_PAGE_ITEMS)
        .clamp(1, operation_registry::MAX_PAGE_ITEMS)
}

fn authoritative_path(context: &DatasetContext, explicit: Option<&str>, default: &str) -> PathBuf {
    let root = context
        .repository_root
        .as_ref()
        .unwrap_or(&context.artifact_root);
    explicit.map_or_else(
        || root.join(default),
        |path| {
            let path = Path::new(path);
            if path.is_absolute() {
                path.to_path_buf()
            } else {
                root.join(path)
            }
        },
    )
}

fn bounded_authoritative_path(
    context: &DatasetContext,
    explicit: &str,
) -> Result<PathBuf, MachineError> {
    let root = context
        .repository_root
        .as_ref()
        .unwrap_or(&context.artifact_root);
    let canonical_root = root.canonicalize().map_err(|error| {
        MachineError::new(
            elements_app::ErrorKind::Internal,
            format!(
                "resolve session repository authority {}: {error}",
                root.display()
            ),
            true,
        )
        .with_detail("authority_root", root.display().to_string())
    })?;
    let path = Path::new(explicit);
    let candidate = if path.is_absolute() {
        path.to_path_buf()
    } else {
        root.join(path)
    };
    let canonical_candidate = candidate.canonicalize().map_err(|error| {
        let kind = if error.kind() == io::ErrorKind::NotFound {
            elements_app::ErrorKind::NotFound
        } else {
            elements_app::ErrorKind::Internal
        };
        MachineError::new(
            kind,
            format!(
                "resolve plan migration audit source {}: {error}",
                candidate.display()
            ),
            error.kind() != io::ErrorKind::InvalidData,
        )
        .with_detail("path", candidate.display().to_string())
        .with_detail("authority_root", canonical_root.display().to_string())
    })?;
    if !canonical_candidate.starts_with(&canonical_root) {
        return Err(MachineError::new(
            elements_app::ErrorKind::InvalidInput,
            format!(
                "plan migration audit source {} is outside session repository authority {}",
                candidate.display(),
                canonical_root.display()
            ),
            false,
        )
        .with_detail("path", candidate.display().to_string())
        .with_detail("authority_root", canonical_root.display().to_string()));
    }
    Ok(canonical_candidate)
}

fn read_intent_records(path: &Path) -> Result<Vec<IntentRecord>, MachineError> {
    let bytes = fs::read(path).map_err(|error| {
        let kind = if error.kind() == io::ErrorKind::NotFound {
            elements_app::ErrorKind::NotFound
        } else {
            elements_app::ErrorKind::Internal
        };
        MachineError::new(
            kind,
            format!(
                "read plan migration audit source {}: {error}",
                path.display()
            ),
            error.kind() != io::ErrorKind::InvalidData,
        )
        .with_detail("path", path.display().to_string())
    })?;
    let mut records = Vec::new();
    for (index, line) in bytes.split(|byte| *byte == b'\n').enumerate() {
        let text = std::str::from_utf8(line).map_err(|error| {
            MachineError::new(
                elements_app::ErrorKind::InvalidInput,
                format!(
                    "{}:{}: plan migration audit source is not UTF-8: {error}",
                    path.display(),
                    index + 1
                ),
                false,
            )
            .with_detail("path", path.display().to_string())
            .with_detail("line", (index + 1).to_string())
        })?;
        let trimmed = text.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        records.push(serde_json::from_str(trimmed).map_err(|error| {
            MachineError::new(
                elements_app::ErrorKind::InvalidInput,
                format!(
                    "{}:{}: invalid plan migration audit record: {error}",
                    path.display(),
                    index + 1
                ),
                false,
            )
            .with_detail("path", path.display().to_string())
            .with_detail("line", (index + 1).to_string())
        })?);
    }
    Ok(records)
}

fn migration_audit_item(
    item: &intent_migration::V5MigrationAuditItem,
) -> io::Result<protocol::PlanMigrationAuditItem> {
    let value = serde_json::to_value(item).map_err(io::Error::other)?;
    let category = value["category"].as_str().unwrap_or_default().to_owned();
    let (reason, requires_human_review) = match category.as_str() {
        "concrete_one_to_one_candidate" => (
            "exactly one observed candidate resolves from required legacy mappings",
            false,
        ),
        "missing_candidate" => (
            "no observed candidate resolves from required legacy mappings",
            false,
        ),
        "multi_match_needing_decomposition" => (
            "multiple observed candidates require explicit plan decomposition",
            true,
        ),
        "overlap_needing_resolution" => (
            "another legacy plan claims the same singular observed candidate",
            true,
        ),
        "unmapped_conceptual_record" => (
            "conceptual legacy plan has no explicit observed mapping",
            true,
        ),
        "explicit_lifecycle_decision_needed" => (
            "legacy terminal or not-applicable lifecycle requires an explicit decision",
            true,
        ),
        "composed_compatible" => (
            "legacy composed plan can remain composed after child review",
            false,
        ),
        _ => ("legacy plan has an unknown migration disposition", true),
    };
    Ok(protocol::PlanMigrationAuditItem {
        plan_id: item.plan_id.clone(),
        source_schema_version: item.source_schema_version.clone(),
        project_id: value["project_id"].as_str().unwrap_or_default().to_owned(),
        migration: value
            .get("migration")
            .cloned()
            .filter(|value| !value.is_null()),
        name: item.name.clone(),
        lifecycle: value["lifecycle"].as_str().unwrap_or_default().to_owned(),
        specificity: value["specificity"].as_str().unwrap_or_default().to_owned(),
        category: category.clone(),
        disposition: category,
        reasons: vec![reason.into()],
        requires_human_review,
        required_mapping_ids: item.required_mapping_ids.clone(),
        observed_ids: item.observed_ids.clone(),
        overlap_plan_ids: item.overlap_plan_ids.clone(),
        conflicting_plan_ids: item.overlap_plan_ids.clone(),
    })
}

fn parse<T: DeserializeOwned>(value: Option<Value>) -> io::Result<T> {
    serde_json::from_value(value.unwrap_or(Value::Null))
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

fn parse_plan_filter<T>(values: &[String], field: &str) -> io::Result<BTreeSet<T>>
where
    T: DeserializeOwned + Ord,
{
    values
        .iter()
        .map(|value| {
            serde_json::from_value(Value::String(value.clone())).map_err(|error| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid plan {field} {value:?}: {error}"),
                )
            })
        })
        .collect()
}

fn page_slice<T>(values: Vec<T>, offset: usize, end: usize) -> Vec<T> {
    values
        .into_iter()
        .skip(offset)
        .take(end.saturating_sub(offset))
        .collect()
}
#[allow(clippy::needless_pass_by_value)] // Designed for direct use with Result::map_err.
fn machine_io(error: MachineError) -> io::Error {
    io::Error::other(format!(
        "machine_error:{}",
        json!({"kind":error.kind.as_str(),"code":error.code,"message":error.message,"retryable":error.recoverable,"details":error.details})
    ))
}

fn structural_current_cache_key(
    params: &protocol::ViewParams,
    changed_paths: &BTreeSet<String>,
    current_witness: Option<&str>,
) -> String {
    serde_json::to_string(&json!({
        "scope": params.scope,
        "kinds": params.kinds,
        "path_prefix": params.path_prefix,
        "language": params.language,
        "is_test": params.is_test,
        "is_generated": params.is_generated,
        "layer": params.layer,
        "in_cycle": params.in_cycle,
        "package": params.package,
        "tags": params.tags,
        "page_size": params.page.page_size,
        "changed_paths": changed_paths,
        "current_witness": current_witness,
    }))
    .expect("structural current cache key is serializable")
}

fn structural_snapshot_binding(context: &DatasetContext) -> SnapshotBinding {
    if let Ok(Some(cache)) = context.selected_structural_cache()
        && let Ok(Some(snapshot)) = cache.selected_snapshot()
    {
        return SnapshotBinding {
            snapshot_id: snapshot.snapshot_id,
            content_witness: snapshot.content_witness,
        };
    }

    let bytes = fs::read(&context.dataset_path).unwrap_or_default();
    let mut digest = Sha256::new();
    digest.update(b"elements.session.dataset-snapshot/1\0");
    digest.update(bytes.len().to_be_bytes());
    digest.update(bytes);
    let dataset_witness = format!("sha256:{:x}", digest.finalize());
    SnapshotBinding {
        snapshot_id: format!("dataset:{dataset_witness}"),
        content_witness: context
            .structural_freshness
            .recorded_witness
            .clone()
            .unwrap_or(dataset_witness),
    }
}

fn change_history_content_witness(
    records: &[elements_schema::ElementChangeLedgerRecord],
) -> io::Result<String> {
    let mut digest = Sha256::new();
    digest.update(b"elements.change.inspect.history.v1\0");
    for record in records {
        let bytes = serde_json::to_vec(record).map_err(io::Error::other)?;
        digest.update(bytes.len().to_be_bytes());
        digest.update(bytes);
    }
    Ok(format!("sha256:{:x}", digest.finalize()))
}

fn encode_change_inspect_token(source_witness: &str, change_id: &str, offset: usize) -> String {
    let witness = source_witness
        .strip_prefix("sha256:")
        .unwrap_or(source_witness);
    let change_digest = format!("{:x}", Sha256::digest(change_id.as_bytes()));
    format!("change-inspect-v1:{witness}:{change_digest}:{offset}")
}

fn decode_change_inspect_token(
    token: Option<&str>,
    source_witness: &str,
    change_id: &str,
) -> Result<usize, MachineError> {
    let Some(token) = token else {
        return Ok(0);
    };
    let Some(payload) = token.strip_prefix("change-inspect-v1:") else {
        return Err(MachineError::new(
            elements_app::ErrorKind::InvalidInput,
            "invalid Element change page token",
            true,
        )
        .with_detail("page_token", token));
    };
    let mut fields = payload.split(':');
    let (Some(witness), Some(change_digest), Some(offset), None) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        return Err(MachineError::new(
            elements_app::ErrorKind::InvalidInput,
            "invalid Element change page token",
            true,
        )
        .with_detail("page_token", token));
    };
    let expected_witness = source_witness
        .strip_prefix("sha256:")
        .unwrap_or(source_witness);
    let expected_change_digest = format!("{:x}", Sha256::digest(change_id.as_bytes()));
    if witness != expected_witness || change_digest != expected_change_digest {
        return Err(MachineError::new(
            elements_app::ErrorKind::StaleState,
            "Element change page token no longer matches the selected source history",
            true,
        )
        .with_detail("page_token", token)
        .with_detail("source_content_witness", source_witness)
        .with_detail("change_id", change_id));
    }
    offset.parse().map_err(|_| {
        MachineError::new(
            elements_app::ErrorKind::InvalidInput,
            "invalid Element change page token",
            true,
        )
        .with_detail("page_token", token)
    })
}

fn decode_search_token(token: Option<&str>) -> Result<usize, MachineError> {
    let Some(token) = token else {
        return Ok(0);
    };
    token
        .strip_prefix("search-v1:")
        .and_then(|offset| offset.parse().ok())
        .ok_or_else(|| {
            MachineError::new(
                elements_app::ErrorKind::InvalidInput,
                "invalid search page token",
                true,
            )
            .with_detail("page_token", token)
        })
}
fn decode_offset_token(prefix: &str, token: Option<&str>) -> Result<usize, MachineError> {
    let Some(token) = token else {
        return Ok(0);
    };
    token
        .strip_prefix(prefix)
        .and_then(|value| value.parse().ok())
        .ok_or_else(|| {
            MachineError::new(
                elements_app::ErrorKind::InvalidInput,
                "invalid page token",
                true,
            )
            .with_detail("page_token", token)
        })
}

fn native_reconciliation_snapshot_state(
    records: &[V6Record],
    requested: &SnapshotWitness,
) -> String {
    let mut current_snapshots =
        BTreeMap::<String, (&str, &str, &str, &str, &SnapshotWitness)>::new();
    for (id, revision, recorded_at, witness, snapshot) in
        records.iter().filter_map(|record| match record {
            V6Record::ObservedElement(value) => Some((
                value.id.as_str(),
                value.revision_id.as_str(),
                value.recorded_at.as_str(),
                value.content_witness.as_str(),
                &value.snapshot,
            )),
            V6Record::ObservedRelationship(value) => Some((
                value.id.as_str(),
                value.revision_id.as_str(),
                value.recorded_at.as_str(),
                value.content_witness.as_str(),
                &value.snapshot,
            )),
            V6Record::ObservationCoverage(value) => Some((
                value.coverage_id.as_str(),
                value.revision_id.as_str(),
                value.recorded_at.as_str(),
                value.content_witness.as_str(),
                &value.snapshot,
            )),
            _ => None,
        })
    {
        current_snapshots
            .entry(id.to_owned())
            .and_modify(|current| {
                if (recorded_at, revision, witness) > (current.2, current.1, current.3) {
                    *current = (id, revision, recorded_at, witness, snapshot);
                }
            })
            .or_insert((id, revision, recorded_at, witness, snapshot));
    }
    if current_snapshots.is_empty() {
        "indeterminate".into()
    } else if current_snapshots
        .values()
        .all(|(_, _, _, _, snapshot)| *snapshot == requested)
    {
        "current".into()
    } else {
        "stale".into()
    }
}
fn filter(p: &ViewParams) -> RobotFilter {
    RobotFilter {
        scope: p.scope.clone(),
        kinds: p.kinds.clone(),
        limit: p.page.page_size.map(|v| v as usize),
        compact: false,
        path_prefix: p.path_prefix.clone(),
        language: p.language.clone(),
        is_test: p.is_test,
        is_generated: p.is_generated,
        layer: p.layer.clone(),
        in_cycle: p.in_cycle,
        package: p.package.clone(),
        tags: p.tags.clone(),
    }
}
fn graph_filter(p: &ViewParams, context: Option<&DatasetContext>) -> GraphFilter {
    let mut kinds = BTreeSet::new();
    for kind in &p.kinds {
        match kind.as_str() {
            "directory" => {
                kinds.insert(ElementKind::Directory);
            }
            "file" => {
                kinds.insert(ElementKind::File);
            }
            "package" => {
                kinds.insert(ElementKind::Package);
            }
            "symbol" => kinds.extend([
                ElementKind::Type,
                ElementKind::Interface,
                ElementKind::Class,
                ElementKind::Function,
                ElementKind::Const,
                ElementKind::Var,
                ElementKind::Method,
                ElementKind::Field,
            ]),
            "module" => {
                kinds.insert(ElementKind::Module);
            }
            "crate_target" => {
                kinds.insert(ElementKind::CrateTarget);
            }
            _ => {}
        }
    }
    if kinds.is_empty() {
        kinds.extend([
            ElementKind::Directory,
            ElementKind::File,
            ElementKind::Package,
        ]);
    }
    GraphFilter {
        production_only: p.scope == "production",
        tests_only: p.scope == "tests",
        kinds,
        limit: Some(p.page.page_size.unwrap_or(200).clamp(1, 1000) as usize),
        allowed_ids: context.map(|context| filtered_ids(context, &filter(p))),
        anchor_id: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{BufReader, Cursor},
        process::Command,
    };

    fn request(id: i64, method: &str, params: Value) -> Message {
        Message {
            jsonrpc: JSON_RPC.into(),
            id: Some(RequestId::Number(id)),
            method: Some(method.into()),
            params: Some(params),
            result: None,
            error: None,
        }
    }

    #[test]
    fn cache_diagnostics_distinguish_cold_and_corrupt_without_writes() {
        let root = tempfile::tempdir().unwrap();
        assert!(
            Command::new("git")
                .args(["init", "--quiet"])
                .current_dir(root.path())
                .status()
                .unwrap()
                .success()
        );
        let context = DatasetContext::discover_session(root.path()).unwrap();
        assert_eq!(
            structural_cache_diagnostic(&context).code,
            "structural_cache.cold"
        );
        let cache = root
            .path()
            .join(elements_app::structural_cache::DEFAULT_CACHE_PATH);
        assert!(!cache.exists());
        fs::create_dir_all(cache.parent().unwrap()).unwrap();
        let corrupt = b"invalid derived cache bytes";
        fs::write(&cache, corrupt).unwrap();
        assert_eq!(
            structural_cache_diagnostic(&context).code,
            "structural_cache.corrupt"
        );
        assert_eq!(fs::read(&cache).unwrap(), corrupt);
    }

    #[test]
    fn graph_symbol_filter_is_an_umbrella_for_all_symbol_kinds() {
        let filter = graph_filter(
            &ViewParams {
                kinds: vec!["symbol".into()],
                ..ViewParams::default()
            },
            None,
        );
        assert_eq!(
            filter.kinds,
            BTreeSet::from([
                ElementKind::Type,
                ElementKind::Interface,
                ElementKind::Class,
                ElementKind::Function,
                ElementKind::Const,
                ElementKind::Var,
                ElementKind::Method,
                ElementKind::Field,
            ])
        );
    }

    #[test]
    fn graph_filter_accepts_directory_and_includes_it_by_default() {
        let directory = graph_filter(
            &ViewParams {
                kinds: vec!["directory".into()],
                ..ViewParams::default()
            },
            None,
        );
        assert_eq!(directory.kinds, BTreeSet::from([ElementKind::Directory]));

        let defaults = graph_filter(&ViewParams::default(), None);
        assert_eq!(
            defaults.kinds,
            BTreeSet::from([
                ElementKind::Directory,
                ElementKind::File,
                ElementKind::Package,
            ])
        );
    }
    fn input(messages: &[Message]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for message in messages {
            write_frame(&mut bytes, message).unwrap();
        }
        bytes
    }

    fn replies(messages: &[Message]) -> Vec<Message> {
        replies_in(messages, PathBuf::from("."))
    }

    fn replies_in(messages: &[Message], working_directory: PathBuf) -> Vec<Message> {
        let mut output = Vec::new();
        Server::new(&mut output, working_directory)
            .run(&mut BufReader::new(Cursor::new(input(messages))))
            .unwrap();
        let mut reader = BufReader::new(Cursor::new(output));
        let mut replies = Vec::new();
        while let Some(message) = read_frame(&mut reader).unwrap() {
            replies.push(message);
        }
        replies
    }

    fn replies_profiled_in(
        messages: &[Message],
        working_directory: PathBuf,
    ) -> (Vec<Message>, Vec<Value>) {
        let mut output = Vec::new();
        let mut profile = Vec::new();
        Server::with_performance_writer(&mut output, working_directory, &mut profile)
            .run(&mut BufReader::new(Cursor::new(input(messages))))
            .unwrap();
        let mut reader = BufReader::new(Cursor::new(output));
        let mut replies = Vec::new();
        while let Some(message) = read_frame(&mut reader).unwrap() {
            replies.push(message);
        }
        let profile = String::from_utf8(profile)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        (replies, profile)
    }

    fn assert_session_machine_error(response: &Message, expected: &MachineError) {
        let error = response.error.as_ref().unwrap();
        assert_eq!(error.code, expected.code);
        assert_eq!(error.message, expected.message);
        let data = error.data.as_ref().unwrap();
        assert_eq!(data.kind, expected.kind.as_str());
        assert_eq!(data.retryable, expected.recoverable);
        assert_eq!(
            data.details.as_ref().unwrap(),
            &serde_json::to_value(&expected.details).unwrap()
        );
    }

    fn params_with_encoded_size(encoded_bytes: usize) -> Value {
        let empty = json!({"padding": ""});
        let empty_bytes = serde_json::to_vec(&empty).unwrap().len();
        assert!(encoded_bytes >= empty_bytes);
        let params = json!({"padding": "x".repeat(encoded_bytes - empty_bytes)});
        assert_eq!(serde_json::to_vec(&params).unwrap().len(), encoded_bytes);
        params
    }

    fn oversized_params(maximum_bytes: usize) -> Value {
        params_with_encoded_size(maximum_bytes + 1)
    }

    fn initialize_request(id: i64) -> Message {
        request(
            id,
            method::INITIALIZE,
            json!({
                "protocol_name": protocol::PROTOCOL_NAME,
                "supported_versions": protocol::SUPPORTED_VERSIONS,
                "client": {"name": "authority-test", "version": "1"},
                "capabilities": {}
            }),
        )
    }

    fn initialize_git_repository(path: &Path) {
        assert!(
            Command::new("git")
                .args(["init", "-q", "-b", "main"])
                .current_dir(path)
                .status()
                .unwrap()
                .success()
        );
    }

    fn write_current_scaffold(root: &Path) -> PathBuf {
        let path = root.join(elements_app::DEFAULT_SCAFFOLD);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(
            &path,
            "{\"record_type\":\"model\",\"id\":\"model:session\",\"name\":\"session\",\"version\":\"0.1.0\"}\n",
        )
        .unwrap();
        path
    }

    #[test]
    fn repository_open_accepts_current_scaffold_and_working_intent_authority() {
        let root = tempfile::tempdir().unwrap();
        initialize_git_repository(root.path());
        write_current_scaffold(root.path());
        fs::write(
            root.path()
                .join(elements_app::working_intent::DEFAULT_WORKING_INTENT_STORE),
            "{\"schema_version\":\"elements.intent-element/8.0\",\"record_type\":\"intent_element\",\"intent_element_id\":\"intent:session\",\"revision_id\":\"revision:session:1\",\"lifecycle\":\"working\",\"kind\":\"semantic/service\"}\n",
        )
        .unwrap();

        let output = replies_in(
            &[
                initialize_request(1),
                request(2, method::OPEN, json!({"input": ""})),
            ],
            root.path().to_path_buf(),
        );
        let opened = output
            .iter()
            .find(|message| message.id == Some(RequestId::Number(2)))
            .unwrap();
        assert!(opened.error.is_none(), "{opened:?}");
        assert_eq!(opened.result.as_ref().unwrap()["session_id"], "session-1");
    }

    #[test]
    fn bulk_snapshot_migration_session_route_keeps_source_out_of_the_frame() {
        let root = tempfile::tempdir().unwrap();
        initialize_git_repository(root.path());
        write_current_scaffold(root.path());
        fs::write(
            root.path()
                .join(elements_app::working_intent::DEFAULT_WORKING_INTENT_STORE),
            "{\"schema_version\":\"elements.intent-element/8.0\",\"record_type\":\"intent_element\",\"intent_element_id\":\"intent:session\",\"revision_id\":\"revision:session:1\",\"lifecycle\":\"working\",\"kind\":\"semantic/service\"}\n",
        )
        .unwrap();
        let source = b"{\"schema_version\":\"elements.intent-element/8.0\",\"record_type\":\"intent_element\",\"intent_element_id\":\"intent:bulk-session\",\"revision_id\":\"revision:bulk-session:1\",\"lifecycle\":\"working\",\"kind\":\"semantic/service\"}\n";
        let store_root = root
            .path()
            .join(elements_app::chunked_snapshot_store::DEFAULT_CHUNKED_SNAPSHOT_STORE);
        let bulk_store =
            elements_app::bulk_artifact::BulkArtifactStore::open(store_root.join("bulk-artifacts"))
                .unwrap();
        let mut upload = bulk_store
            .begin_upload(elements_app::bulk_artifact::BulkUploadRequest {
                upload_id: elements_schema::V6Identity::new("upload:session-bulk").unwrap(),
                artifact_id: elements_schema::V6Identity::new("artifact:session-bulk").unwrap(),
                scope_id: elements_schema::V6Identity::new("scope:session-bulk").unwrap(),
                expected_content_witness: None,
                limits: elements_schema::BulkArtifactLimits::default(),
            })
            .unwrap();
        upload.ingest(Cursor::new(source)).unwrap();
        let manifest = upload
            .manifest(elements_schema::V6Identity::new("manifest:session-bulk").unwrap())
            .unwrap();
        let handle = upload.finalize(&manifest).unwrap();

        let output = replies_in(
            &[
                initialize_request(1),
                request(2, method::OPEN, json!({"input": ""})),
                request(
                    3,
                    canonical_method::SNAPSHOT_MIGRATE_BULK,
                    json!({
                        "session_id": "session-1",
                        "revision": 1,
                        "source_format": "v8_intent_jsonl",
                        "artifact_handle": handle,
                        "project_id": "project:session-bulk",
                        "apply": true
                    }),
                ),
            ],
            root.path().to_path_buf(),
        );
        let reply = output
            .iter()
            .find(|message| message.id == Some(RequestId::Number(3)))
            .unwrap();
        assert!(reply.error.is_none(), "{reply:?}");
        assert_eq!(
            reply.result.as_ref().unwrap()["data"]["evidence"]["migrated_item_count"],
            1
        );
        assert!(
            root.path()
                .join(store_root.strip_prefix(root.path()).unwrap())
                .join("intent/selected.json")
                .exists()
        );
    }

    #[test]
    fn repository_open_rejects_downrev_and_mixed_scaffold_authority_without_mutation() {
        let cases = [
            (
                "downrev",
                "{\"schema_version\":\"elements.scaffold/5.0\",\"record_type\":\"model\",\"id\":\"legacy-scaffold\",\"name\":\"legacy scaffold\"}\n",
                "1",
            ),
            (
                "mixed",
                concat!(
                    "{\"record_type\":\"model\",\"id\":\"current\",\"name\":\"current\",\"version\":\"0.1.0\"}\n",
                    "{\"schema_version\":\"elements.scaffold/5.0\",\"record_type\":\"model\",\"id\":\"legacy-scaffold\",\"name\":\"legacy scaffold\"}\n"
                ),
                "2",
            ),
        ];
        for (name, contents, expected_index) in cases {
            let root = tempfile::tempdir().unwrap();
            initialize_git_repository(root.path());
            let scaffold = root.path().join(elements_app::DEFAULT_SCAFFOLD);
            fs::create_dir_all(scaffold.parent().unwrap()).unwrap();
            fs::write(&scaffold, contents).unwrap();
            let before = fs::read(&scaffold).unwrap();

            let output = replies_in(
                &[
                    initialize_request(1),
                    request(2, method::OPEN, json!({"input": ""})),
                ],
                root.path().to_path_buf(),
            );
            let rejected = output
                .iter()
                .find(|message| message.id == Some(RequestId::Number(2)))
                .unwrap();
            let error = rejected.error.as_ref().unwrap_or_else(|| panic!("{name}"));
            let data = error.data.as_ref().unwrap();
            assert_eq!(data.kind, "incompatible_authority", "{name}");
            assert!(!data.retryable, "{name}");
            let details = data.details.as_ref().unwrap();
            assert_eq!(details["path"], scaffold.display().to_string(), "{name}");
            assert_eq!(details["record_index"], expected_index, "{name}");
            assert_eq!(details["encountered_schema"], "elements.scaffold/5.0");
            assert_eq!(
                details["required_contract"],
                elements_app::SCAFFOLD_AUTHORITY_CONTRACT
            );
            assert!(rejected.result.is_none(), "{name}");
            assert_eq!(fs::read(&scaffold).unwrap(), before, "{name}");
        }
    }

    #[test]
    fn repository_open_rejects_downrev_working_intent_authority_without_mutation() {
        let root = tempfile::tempdir().unwrap();
        initialize_git_repository(root.path());
        write_current_scaffold(root.path());
        let working_intent = root
            .path()
            .join(elements_app::working_intent::DEFAULT_WORKING_INTENT_STORE);
        fs::write(
            &working_intent,
            "{\"schema_version\":\"elements.intent-element/7.0\",\"record_type\":\"intent_element\",\"intent_element_id\":\"intent:legacy\",\"revision_id\":\"revision:legacy:1\",\"lifecycle\":\"working\",\"kind\":\"semantic/service\"}\n",
        )
        .unwrap();
        let before = fs::read(&working_intent).unwrap();

        let output = replies_in(
            &[
                initialize_request(1),
                request(2, method::OPEN, json!({"input": ""})),
            ],
            root.path().to_path_buf(),
        );
        let rejected = output
            .iter()
            .find(|message| message.id == Some(RequestId::Number(2)))
            .unwrap();
        let error = rejected.error.as_ref().unwrap();
        let data = error.data.as_ref().unwrap();
        assert_eq!(data.kind, "incompatible_authority");
        assert!(!data.retryable);
        let details = data.details.as_ref().unwrap();
        assert_eq!(details["path"], working_intent.display().to_string());
        assert_eq!(details["record_index"], "1");
        assert_eq!(details["encountered_schema"], "elements.intent-element/7.0");
        assert_eq!(
            details["required_contract"],
            "native Specification 8 working-intent authority"
        );
        assert!(rejected.result.is_none());
        assert_eq!(fs::read(&working_intent).unwrap(), before);
    }

    #[test]
    fn explicit_large_dataset_ignores_unrelated_downrev_repository_authority() {
        let root = tempfile::tempdir().unwrap();
        initialize_git_repository(root.path());
        let unrelated = root.path().join(elements_app::DEFAULT_SCAFFOLD);
        fs::create_dir_all(unrelated.parent().unwrap()).unwrap();
        fs::write(
            unrelated,
            "{\"schema_version\":\"elements.scaffold/5.0\",\"record_type\":\"model\",\"id\":\"legacy\",\"name\":\"legacy\"}\n",
        )
        .unwrap();
        let explicit_dir = root.path().join("explicit");
        fs::create_dir_all(&explicit_dir).unwrap();
        let explicit = explicit_dir.join("dataset.jsonl");
        fs::write(
            &explicit,
            format!(
                "{{\"record_type\":\"model\",\"id\":\"large\",\"name\":\"large\",\"version\":\"0.1.0\",\"payload\":\"{}\"}}\n",
                "x".repeat(512 * 1024)
            ),
        )
        .unwrap();

        let output = replies_in(
            &[
                initialize_request(1),
                request(
                    2,
                    method::OPEN,
                    json!({"input": explicit.display().to_string()}),
                ),
            ],
            root.path().to_path_buf(),
        );
        let opened = output
            .iter()
            .find(|message| message.id == Some(RequestId::Number(2)))
            .unwrap();
        assert!(opened.error.is_none(), "{opened:?}");
        assert_eq!(opened.result.as_ref().unwrap()["session_id"], "session-1");
    }

    #[test]
    fn repository_reopen_fails_after_scaffold_is_replaced_with_downrev_authority() {
        let root = tempfile::tempdir().unwrap();
        initialize_git_repository(root.path());
        let scaffold = write_current_scaffold(root.path());
        let mut output = Vec::new();
        let mut server = Server::new(&mut output, root.path().to_path_buf());
        server.handle(initialize_request(1)).unwrap();
        server
            .handle(request(2, method::OPEN, json!({"input": ""})))
            .unwrap();
        fs::write(
            &scaffold,
            "{\"schema_version\":\"elements.scaffold/5.0\",\"record_type\":\"model\",\"id\":\"legacy\",\"name\":\"legacy\"}\n",
        )
        .unwrap();
        server
            .handle(request(3, method::OPEN, json!({"input": ""})))
            .unwrap();
        drop(server);

        let mut reader = BufReader::new(Cursor::new(output));
        let mut replies = Vec::new();
        while let Some(message) = read_frame(&mut reader).unwrap() {
            replies.push(message);
        }
        let first = replies
            .iter()
            .find(|message| message.id == Some(RequestId::Number(2)))
            .unwrap();
        assert_eq!(first.result.as_ref().unwrap()["session_id"], "session-1");
        let second = replies
            .iter()
            .find(|message| message.id == Some(RequestId::Number(3)))
            .unwrap();
        assert_eq!(
            second.error.as_ref().unwrap().data.as_ref().unwrap().kind,
            "incompatible_authority"
        );
        assert!(second.result.is_none());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn working_intent_session_matches_canonical_view_and_derive_results() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir_all(root.path().join(".elements")).unwrap();
        let scaffold = root.path().join(elements_app::DEFAULT_SCAFFOLD);
        fs::write(
            &scaffold,
            concat!(
                "{\"record_type\":\"model\",\"id\":\"model:session\",\"name\":\"session\",\"version\":\"0.1.0\"}\n",
                "{\"record_type\":\"element\",\"id\":\"file:session\",\"kind\":\"file\",\"semantic_locator\":{\"kind\":\"file\",\"repo_relative_path\":\"session.rs\"}}\n"
            ),
        )
        .unwrap();
        assert!(
            Command::new("git")
                .args(["init", "-q", "-b", "main"])
                .current_dir(root.path())
                .status()
                .unwrap()
                .success()
        );
        let element = serde_json::from_value(json!({
            "schema_version": "elements.intent-element/8.0",
            "record_type": "intent_element",
            "intent_element_id": "intent:session",
            "revision_id": "revision:session:1",
            "content_witness": format!("sha256:{}", "a".repeat(64)),
            "lifecycle": "working",
            "kind": "semantic/service",
            "name": "session",
            "content": {"purpose": "transport parity"},
            "recorded_at": "2026-08-19T00:00:00Z"
        }))
        .unwrap();
        let mut workspace =
            elements_app::working_intent::WorkingIntentWorkspace::in_memory(root.path(), [element])
                .unwrap();
        workspace.replace_all(workspace.elements().clone()).unwrap();
        let pin = elements_app::working_intent_workflow::pin(
            root.path(),
            &elements_app::working_intent_workflow::WorkingIntentPinRequest {
                view: elements_app::working_intent_workflow::WorkingIntentViewRequest::default(),
                provenance: elements_app::intent_pinning::IntentPinProvenance {
                    actor: elements_schema::V6Identity::new("agent:session-test").unwrap(),
                    pinned_at: elements_schema::V6Identity::new("2026-08-19T00:01:00Z").unwrap(),
                },
            },
        )
        .unwrap();
        let mismatched_view = json!({
            "pin_id": pin.pin_id,
            "version": {
                "mode": "pinned",
                "revision_id": "intent-pin:unrelated",
                "witness": pin.view_witness,
                "object_id": pin.object_id
            }
        });

        let derive_value = json!({
            "request": {
                "schema_version": "elements.as-built-working-derivation/1.0",
                "derivation_id": "derivation:session",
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
        let legacy_derive_value = derive_value["request"].clone();
        let replies = replies_in(
            &[
                request(
                    1,
                    method::INITIALIZE,
                    json!({
                        "protocol_name": protocol::PROTOCOL_NAME,
                        "supported_versions": protocol::SUPPORTED_VERSIONS,
                        "client": {"name": "specification-8-test", "version": "1"},
                        "capabilities": {}
                    }),
                ),
                request(2, method::OPEN, json!({"input": scaffold})),
                request(
                    3,
                    protocol::canonical_method::ARCHITECTURE_INTENT_VIEW,
                    json!({"session_id": "session-1", "revision": 1, "request": {}}),
                ),
                request(
                    4,
                    protocol::canonical_method::ARCHITECTURE_INTENT_DERIVE,
                    json!({
                        "session_id": "session-1",
                        "revision": 1,
                        "request": derive_value
                    }),
                ),
                request(
                    5,
                    protocol::canonical_method::ARCHITECTURE_INTENT_DERIVE,
                    json!({
                        "session_id": "session-1",
                        "revision": 1,
                        "request": legacy_derive_value,
                        "save": true
                    }),
                ),
                request(
                    6,
                    protocol::canonical_method::ARCHITECTURE_INTENT_VIEW,
                    json!({
                        "session_id": "session-1",
                        "revision": 1,
                        "request": mismatched_view
                    }),
                ),
            ],
            root.path().to_path_buf(),
        );
        let reply = |id| {
            replies
                .iter()
                .find(|message| message.id == Some(RequestId::Number(id)))
                .unwrap()
        };
        let direct_view = elements_app::working_intent_workflow::view(
            root.path(),
            &elements_app::working_intent_workflow::WorkingIntentViewRequest::default(),
        )
        .unwrap();
        assert_eq!(
            reply(3).result.as_ref().unwrap()["data"],
            serde_json::to_value(direct_view).unwrap()
        );
        let canonical_derive = serde_json::from_value(derive_value).unwrap();
        let direct_derive =
            elements_app::working_intent_workflow::derive(root.path(), &canonical_derive).unwrap();
        assert_eq!(
            reply(4).result.as_ref().unwrap()["data"],
            serde_json::to_value(direct_derive).unwrap()
        );
        let incompatible = reply(5).error.as_ref().unwrap();
        assert_eq!(incompatible.code, error_code::INVALID_PARAMS);
        assert_eq!(incompatible.data.as_ref().unwrap().kind, "invalid_params");
        let mismatch = reply(6).error.as_ref().unwrap();
        assert_eq!(mismatch.code, elements_app::ErrorKind::Conflict.code());
        assert_eq!(mismatch.data.as_ref().unwrap().kind, "conflict");
        assert!(mismatch.message.contains("revision mismatch"));
    }

    #[test]
    #[allow(clippy::too_many_lines)] // One session proves metadata identity, current observation, and read-only behavior.
    fn working_intent_session_resolves_against_repository_current_observation() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir_all(root.path().join(".elements")).unwrap();
        fs::create_dir_all(root.path().join("src")).unwrap();
        fs::write(
            root.path().join(DEFAULT_PROJECT_METADATA),
            r#"{"schema_version":"elements.project/1.0","provider":"elements","project_id":"project:repository-current"}"#,
        )
        .unwrap();
        fs::write(
            root.path().join("src/service.go"),
            "package service\n\ntype Service struct{}\n",
        )
        .unwrap();
        assert!(
            Command::new("git")
                .args(["init", "-q", "-b", "main"])
                .current_dir(root.path())
                .status()
                .unwrap()
                .success()
        );
        let output = scaffold::generate_with_registry_read_only(
            root.path(),
            &ScaffoldOptions::default(),
            &root.path().join(scaffold::DEFAULT_REGISTRY),
        )
        .unwrap();
        let observed = output
            .semantic_records
            .iter()
            .find_map(|record| match record {
                V6Record::ObservedElement(value)
                    if value
                        .semantic_locator
                        .as_ref()
                        .is_some_and(|locator| locator.repo_relative_path == "src/service.go") =>
                {
                    Some(value.clone())
                }
                _ => None,
            })
            .unwrap();
        let project_id = observed.applicability.project_id.clone();
        let locator = observed.semantic_locator.as_ref().unwrap();
        let scaffold_path = root.path().join(elements_app::DEFAULT_SCAFFOLD);
        scaffold::write_artifact(&output, &scaffold_path).unwrap();
        let observations_path = root.path().join(scaffold::DEFAULT_OBSERVATIONS_OUTPUT);
        scaffold::write_semantic_artifact(&output, &observations_path).unwrap();
        fs::write(
            root.path()
                .join(elements_app::working_intent::DEFAULT_WORKING_INTENT_STORE),
            format!(
                "{}\n",
                json!({
                    "schema_version": "elements.intent-element/8.0",
                    "record_type": "intent_element",
                    "intent_element_id": "intent:repository-current",
                    "revision_id": "revision:repository-current:1",
                    "content_witness": format!("sha256:{}", "d".repeat(64)),
                    "lifecycle": "working",
                    "kind": observed.element_kind,
                    "name": observed.name,
                    "repo_relative_path": locator.repo_relative_path,
                    "language": locator.language,
                    "content": {"purpose": "repository-current session contract"},
                    "recorded_at": "2026-08-20T00:00:00Z"
                })
            ),
        )
        .unwrap();
        let observations_before = fs::read(&observations_path).unwrap();

        let replies = replies_in(
            &[
                request(
                    1,
                    method::INITIALIZE,
                    json!({
                        "protocol_name": protocol::PROTOCOL_NAME,
                        "supported_versions": {
                            "min": {"major": 1, "minor": 2},
                            "max": {"major": 1, "minor": 2}
                        },
                        "client": {"name": "specification-8-current-observation", "version": "1"},
                        "capabilities": {}
                    }),
                ),
                request(2, method::OPEN, json!({"input": scaffold_path})),
                request(
                    3,
                    protocol::canonical_method::ARCHITECTURE_INTENT_VIEW,
                    json!({"session_id": "session-1", "revision": 1, "request": {}}),
                ),
                request(
                    4,
                    protocol::canonical_method::ARCHITECTURE_CORRESPONDENCE_RESOLVE_BATCH,
                    json!({
                        "session_id": "session-1",
                        "revision": 1,
                        "request": {
                            "applicability": {"project_id": project_id},
                            "observation": {"source": "repository_current"}
                        }
                    }),
                ),
            ],
            root.path().to_path_buf(),
        );
        let reply = |id| {
            replies
                .iter()
                .find(|message| message.id == Some(RequestId::Number(id)))
                .unwrap()
        };
        assert_eq!(
            reply(2).result.as_ref().unwrap()["project_id"],
            "project:repository-current"
        );
        assert!(reply(3).error.is_none());
        assert!(
            reply(3).result.as_ref().unwrap()["data"]["view"]["elements"]
                .as_array()
                .is_some_and(|elements| !elements.is_empty())
        );
        assert!(reply(4).error.is_none());
        assert!(
            reply(4).result.as_ref().unwrap()["data"]["response"]["counts"]["total"]
                .as_u64()
                .is_some_and(|total| total > 0)
        );
        assert_eq!(fs::read(&observations_path).unwrap(), observations_before);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn protocol_v12_gates_and_delegates_all_v6_workflows_without_external_writes() {
        for minor in [0, 1] {
            let messages = vec![request(
                1,
                method::INITIALIZE,
                json!({
                    "protocol_name": protocol::PROTOCOL_NAME,
                    "supported_versions": {
                        "min": {"major": 1, "minor": minor},
                        "max": {"major": 1, "minor": minor}
                    },
                    "client": {"name": "legacy", "version": "1"},
                    "capabilities": {}
                }),
            )];
            let output = replies(&messages);
            let error = output[0].error.as_ref().unwrap();
            assert_eq!(error.code, error_code::INCOMPATIBLE_PROTOCOL);
            assert_eq!(error.data.as_ref().unwrap().kind, "incompatible_protocol");
        }

        let dataset =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/ccsm/selfhost-slice.jsonl");
        let directory = tempfile::tempdir().unwrap();
        let provider_files = [
            (".goals-provider", "goals"),
            (".beads-provider", "beads"),
            (".rosetta-provider", "rosetta"),
        ];
        for (path, authority) in provider_files {
            fs::write(
                directory.path().join(path),
                format!("{{\"authority\":\"{authority}\",\"unchanged\":true}}\n"),
            )
            .unwrap();
        }
        let before_provider_files = provider_files.map(|(path, _)| {
            (
                directory.path().join(path),
                fs::read(directory.path().join(path)).unwrap(),
            )
        });
        let before_entries = fs::read_dir(directory.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<BTreeSet<_>>();
        let workflow_request = json!({
            "schema_version": workflow_v6::WORKFLOW_SCHEMA_VERSION,
            "operation": "reconcile",
            "applicability": {
                "project_id": "project:test",
                "semantic_plane": "semantic"
            },
            "snapshot": {
                "snapshot_id": "snapshot:session-test",
                "content_witness": format!("sha256:{}", "0".repeat(64)),
                "observed_at": "2026-07-29T00:00:00Z",
                "provider_id": "provider:session-test"
            },
            "producer_version": "elements.reconciliation/2.0",
            "evaluated_at": "2026-07-29T00:00:00Z"
        });
        let messages = [
            request(
                1,
                method::INITIALIZE,
                json!({
                    "protocol_name": protocol::PROTOCOL_NAME,
                    "supported_versions": {
                        "min": {"major": 1, "minor": 2},
                        "max": {"major": 1, "minor": 2}
                    },
                    "client": {"name": "v6-viewer", "version": "1"},
                    "capabilities": {}
                }),
            ),
            request(2, method::OPEN, json!({"input": dataset})),
            request(
                3,
                method::V6_RECONCILE,
                json!({
                    "session_id": "session-1",
                    "revision": 1,
                    "request": workflow_request,
                    "v6_records": [],
                    "change_records": []
                }),
            ),
            request(
                4,
                method::V6_SHOW_LENS,
                json!({
                    "session_id": "session-1",
                    "revision": 1,
                    "request": workflow_request,
                    "v6_records": [],
                    "change_records": []
                }),
            ),
        ];
        let output = replies_in(&messages, directory.path().to_path_buf());
        let reply = |id| {
            output
                .iter()
                .find(|message| message.id == Some(RequestId::Number(id)))
                .unwrap()
        };
        let initialized = reply(1).result.as_ref().unwrap();
        assert_eq!(
            initialized["negotiated_version"],
            json!({"major": 1, "minor": 2})
        );
        assert_eq!(
            initialized["capabilities"]["projection_contracts"],
            json!(["elements.structural-response/2.0"])
        );
        for capability in [
            "planned_architecture",
            "planned_architecture_v5",
            "plan_migration_audit",
            "native_v6_records",
            "relationship_registry_v6",
            "observation_coverage_v6",
            "correspondence_v6",
            "reconciliation_v6",
            "migration_v6",
            "change_anchors_v3",
            "lenses_v6",
        ] {
            assert!(
                initialized["capabilities"].get(capability).is_none(),
                "legacy capability leaked into the default handshake: {capability}"
            );
        }
        assert!(initialized["capabilities"].get("workflows_v6").is_none());
        assert_eq!(
            initialized["capabilities"]["structural_registry_version"],
            operation_registry::REGISTRY_SCHEMA_VERSION
        );
        let structural_operations = initialized["capabilities"]["structural_operations"]
            .as_array()
            .unwrap();
        assert_eq!(
            structural_operations.len(),
            operation_registry::operations()
                .iter()
                .filter(|operation| {
                    !operation_registry::legacy_only_operation(operation.id)
                        && canonical_session_dispatch(operation.id).is_some()
                })
                .count()
        );
        let node = structural_operations
            .iter()
            .find(|operation| operation["operation_id"] == "structural.node")
            .unwrap();
        assert_eq!(node["application_service"], "robot_read");
        assert_eq!(node["canonical_transport"], "session:structural.node");
        assert!(
            structural_operations
                .iter()
                .any(|operation| { operation["operation_id"] == "architecture.intent.view" })
        );
        assert!(
            !structural_operations
                .iter()
                .any(|operation| operation["operation_id"] == "architecture.assertion.list")
        );
        assert_eq!(
            node["aliases"],
            json!([{"name":"view/node","hidden":true,"deprecated":true}])
        );
        assert!(structural_operations.iter().all(|operation| {
            let id = operation["operation_id"].as_str().unwrap();
            !id.contains("context") && !id.contains("task")
        }));
        assert!(structural_operations.iter().all(|operation| {
            canonical_session_operation(
                operation["canonical_transport"]
                    .as_str()
                    .unwrap()
                    .strip_prefix("session:")
                    .unwrap(),
            )
            .and_then(|descriptor| canonical_session_dispatch(descriptor.id))
            .is_some()
        }));
        assert!(
            structural_operations
                .iter()
                .all(|operation| operation["operation_id"] != "architecture.mutation.apply")
        );
        for operation_id in [
            "architecture.intent.view",
            "architecture.intent.derive",
            "architecture.intent.pin",
            "architecture.intent.accept",
            "architecture.correspondence.resolve",
            "architecture.correspondence.resolve_batch",
        ] {
            assert!(structural_operations.iter().any(|operation| {
                operation["operation_id"] == operation_id
                    && operation["canonical_transport"] == format!("session:{operation_id}")
            }));
        }

        let request: WorkflowRequest = serde_json::from_value(workflow_request.clone()).unwrap();
        let direct =
            workflow_v6::execute_dataset(WorkflowDataset::records_only(&[]), &request).unwrap();
        assert_eq!(
            reply(3).result.as_ref().unwrap()["data"],
            serde_json::to_value(direct).unwrap()
        );
        let mismatch = reply(4).error.as_ref().unwrap();
        assert_eq!(mismatch.data.as_ref().unwrap().kind, "invalid_input");
        assert_eq!(
            mismatch.data.as_ref().unwrap().details.as_ref().unwrap()["expected_operation"],
            "show_lens"
        );
        for (path, before) in before_provider_files {
            assert_eq!(fs::read(path).unwrap(), before);
        }
        let after_entries = fs::read_dir(directory.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<BTreeSet<_>>();
        assert_eq!(after_entries, before_entries);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn protocol_v12_workflow_errors_match_the_shared_machine_contract() {
        let dataset =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/ccsm/selfhost-slice.jsonl");
        let valid_request = json!({
            "schema_version": workflow_v6::WORKFLOW_SCHEMA_VERSION,
            "operation": "reconcile",
            "applicability": {
                "project_id": "project:test",
                "semantic_plane": "semantic"
            },
            "snapshot": {
                "snapshot_id": "snapshot:session-test",
                "content_witness": format!("sha256:{}", "0".repeat(64)),
                "observed_at": "2026-07-29T00:00:00Z",
                "provider_id": "provider:session-test"
            },
            "producer_version": "elements.reconciliation/2.0",
            "evaluated_at": "2026-07-29T00:00:00Z"
        });
        let unknown_request = json!({
            "schema_version": workflow_v6::WORKFLOW_SCHEMA_VERSION,
            "operation": "reconcile",
            "applicability": {
                "project_id": "project:test",
                "semantic_plane": "semantic"
            },
            "snapshot": {
                "snapshot_id": "snapshot:session-test",
                "content_witness": format!("sha256:{}", "0".repeat(64)),
                "observed_at": "2026-07-29T00:00:00Z",
                "provider_id": "provider:session-test"
            },
            "producer_version": "elements.reconciliation/2.0",
            "evaluated_at": "2026-07-29T00:00:00Z",
            "unknown_operation_field": true
        });
        let unsupported_record = json!({
            "schema_version": "vendor.architecture/1.0",
            "record_type": "vendor_record"
        });
        let malformed_record = json!({
            "schema_version": "elements.intent/4.0",
            "record_type": "planned_architecture_assertion"
        });
        let change: Value = serde_json::from_str(
            include_str!("../../../testdata/specification-v6/change-anchors.jsonl")
                .lines()
                .next()
                .unwrap(),
        )
        .unwrap();
        let invalid_change_history = vec![change.clone(), change];

        let expected_unknown = decode_v6_workflow_request(unknown_request.clone()).unwrap_err();
        let expected_unsupported = elements_app::change_provider::decode_v6_workflow_dataset(
            std::slice::from_ref(&unsupported_record),
            &[],
        )
        .unwrap_err();
        let expected_malformed = elements_app::change_provider::decode_v6_workflow_dataset(
            std::slice::from_ref(&malformed_record),
            &[],
        )
        .unwrap_err();
        let expected_change =
            elements_app::change_provider::decode_v6_workflow_dataset(&[], &invalid_change_history)
                .unwrap_err();
        let expected_missing_records = missing_v6_workflow_authority("v6_records");
        let expected_missing_changes = missing_v6_workflow_authority("change_records");

        let messages = [
            request(
                1,
                method::INITIALIZE,
                json!({
                    "protocol_name": protocol::PROTOCOL_NAME,
                    "supported_versions": {
                        "min": {"major": 1, "minor": 2},
                        "max": {"major": 1, "minor": 2}
                    },
                    "client": {"name": "v6-viewer", "version": "1"},
                    "capabilities": {}
                }),
            ),
            request(2, method::OPEN, json!({"input": dataset})),
            request(
                3,
                method::V6_RECONCILE,
                json!({
                    "session_id": "session-1",
                    "revision": 1,
                    "request": unknown_request,
                    "v6_records": [],
                    "change_records": []
                }),
            ),
            request(
                4,
                method::V6_RECONCILE,
                json!({
                    "session_id": "session-1",
                    "revision": 1,
                    "request": valid_request,
                    "v6_records": [unsupported_record],
                    "change_records": []
                }),
            ),
            request(
                5,
                method::V6_RECONCILE,
                json!({
                    "session_id": "session-1",
                    "revision": 1,
                    "request": valid_request,
                    "v6_records": [malformed_record],
                    "change_records": []
                }),
            ),
            request(
                6,
                method::V6_RECONCILE,
                json!({
                    "session_id": "session-1",
                    "revision": 1,
                    "request": valid_request,
                    "v6_records": [],
                    "change_records": invalid_change_history
                }),
            ),
            request(
                7,
                method::V6_RECONCILE,
                json!({
                    "session_id": "session-1",
                    "revision": 1,
                    "request": valid_request,
                    "change_records": []
                }),
            ),
            request(
                8,
                method::V6_RECONCILE,
                json!({
                    "session_id": "session-1",
                    "revision": 1,
                    "request": valid_request,
                    "v6_records": []
                }),
            ),
        ];
        let output = replies(&messages);
        let reply = |id| {
            output
                .iter()
                .find(|message| message.id == Some(RequestId::Number(id)))
                .unwrap()
        };
        for (id, expected) in [
            (3, &expected_unknown),
            (4, &expected_unsupported),
            (5, &expected_malformed),
            (6, &expected_change),
            (7, &expected_missing_records),
            (8, &expected_missing_changes),
        ] {
            assert_session_machine_error(reply(id), expected);
        }
    }

    #[test]
    fn canonical_structural_node_dispatches_with_deprecated_alias_parity() {
        let dataset =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/ccsm/minimal.jsonl");
        let params = json!({
            "session_id": "session-1",
            "revision": 1,
            "id": "pkg:pkg/loader"
        });
        let messages = [
            request(
                1,
                method::INITIALIZE,
                json!({
                    "protocol_name": protocol::PROTOCOL_NAME,
                    "supported_versions": protocol::SUPPORTED_VERSIONS,
                    "client": {"name": "viewer", "version": "1"},
                    "capabilities": {}
                }),
            ),
            request(2, method::OPEN, json!({"input": dataset})),
            request(
                3,
                protocol::canonical_method::STRUCTURAL_NODE,
                params.clone(),
            ),
            request(4, method::NODE, params),
        ];

        let output = replies(&messages);
        let canonical = output
            .iter()
            .find(|message| message.id == Some(RequestId::Number(3)))
            .unwrap();
        let alias = output
            .iter()
            .find(|message| message.id == Some(RequestId::Number(4)))
            .unwrap();
        assert!(canonical.error.is_none());
        assert_eq!(canonical.result, alias.result);
    }

    #[test]
    fn canonical_structural_projections_accept_an_exact_codebase_anchor() {
        let dataset =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/ccsm/minimal.jsonl");
        let messages = [
            request(
                1,
                method::INITIALIZE,
                json!({
                    "protocol_name": protocol::PROTOCOL_NAME,
                    "supported_versions": protocol::SUPPORTED_VERSIONS,
                    "client": {"name": "viewer", "version": "1"},
                    "capabilities": {}
                }),
            ),
            request(2, method::OPEN, json!({"input": dataset})),
            request(
                3,
                protocol::canonical_method::STRUCTURAL_NODE,
                json!({"session_id": "session-1", "revision": 1, "id": "repo"}),
            ),
            request(
                4,
                protocol::canonical_method::STRUCTURAL_GRAPH,
                json!({
                    "session_id": "session-1",
                    "revision": 1,
                    "root_id": "repo",
                    "depth": 1
                }),
            ),
        ];

        let output = replies(&messages);
        let node = output
            .iter()
            .find(|message| message.id == Some(RequestId::Number(3)))
            .unwrap();
        assert!(node.error.is_none());
        assert_eq!(node.result.as_ref().unwrap()["data"]["id"], "repo");

        let graph = output
            .iter()
            .find(|message| message.id == Some(RequestId::Number(4)))
            .unwrap();
        assert!(graph.error.is_none());
        let nodes = graph.result.as_ref().unwrap()["data"]["nodes"]
            .as_array()
            .unwrap();
        assert!(nodes.iter().any(|node| node["id"] == "repo"));
        assert_eq!(graph.result.as_ref().unwrap()["total_nodes"], 3);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn both_graph_routes_reconstruct_dense_filtered_and_rooted_graphs() {
        let root = tempfile::tempdir().unwrap();
        let dataset = root.path().join("graph.jsonl");
        let mut records = vec![
            json!({"record_type":"model", "id":"model:dense", "name":"dense", "version":"0.1.0"}),
            json!({"record_type":"element", "id":"isolated", "kind":"file", "name":"isolated", "semantic_locator":{"kind":"file", "repo_relative_path":"isolated"}}),
        ];
        for parent in ["parent", "secondary"] {
            records.push(
                json!({"record_type":"element", "id":parent, "kind":"package", "name":parent, "semantic_locator":{"kind":"package", "language":"rust", "package_path":parent}}),
            );
        }
        for source in 0..16 {
            let id = format!("node-{source:02}");
            records.push(json!({"record_type":"element", "id":id, "kind":"file", "name":id, "semantic_locator":{"kind":"file", "repo_relative_path":id}}));
            for parent in ["parent", "secondary"] {
                records.push(json!({"record_type":"containment", "id":format!("{parent}-{id}"), "parent":parent, "child":id, "is_primary":parent == "parent"}));
            }
            for target in 0..16 {
                if source != target {
                    records.push(json!({"record_type":"dependency", "id":format!("edge-{source}-{target}"), "source":id, "target":format!("node-{target:02}"), "kind":"import"}));
                }
            }
        }
        fs::write(
            &dataset,
            records
                .iter()
                .map(Value::to_string)
                .collect::<Vec<_>>()
                .join("\n"),
        )
        .unwrap();
        let initialize = request(
            1,
            method::INITIALIZE,
            json!({"protocol_name":protocol::PROTOCOL_NAME, "supported_versions":protocol::SUPPORTED_VERSIONS, "client":{"name":"test", "version":"1"}, "capabilities":{}}),
        );
        let open = request(2, method::OPEN, json!({"input":dataset}));
        let context = DatasetContext::load(Some(&dataset), root.path()).unwrap();
        let fetch = |route: &str, params: Value| {
            let messages = replies(&[initialize.clone(), open.clone(), request(3, route, params)]);
            let opened = messages
                .iter()
                .find(|message| message.id == Some(RequestId::Number(2)))
                .unwrap();
            assert!(opened.error.is_none(), "{:?}", opened.error);
            let reply = messages
                .iter()
                .find(|message| message.id == Some(RequestId::Number(3)))
                .unwrap();
            assert!(reply.error.is_none(), "{:?}", reply.error);
            serde_json::from_value::<protocol::GraphResult>(reply.result.clone().unwrap()).unwrap()
        };
        for route in [canonical_method::STRUCTURAL_GRAPH, method::GRAPH] {
            for (root_id, kinds, expected) in [
                (None, vec![], (19, 240, 32)),
                (Some("node-00"), vec!["file"], (16, 240, 0)),
                (Some("parent"), vec![], (17, 240, 16)),
                (Some("missing"), vec![], (0, 0, 0)),
            ] {
                let mut params = json!({"session_id":"session-1", "revision":1, "root_id":root_id, "depth":1, "kinds":kinds, "page_size":7});
                let mut nodes = BTreeSet::new();
                let mut edges = Vec::new();
                let mut containments = Vec::new();
                let mut pages = 0;
                loop {
                    let page = fetch(route, params.clone());
                    assert!(!page.result_witness.is_empty());
                    assert_eq!(
                        (page.total_nodes, page.total_edges, page.total_containments),
                        expected
                    );
                    assert!(
                        page.returned_nodes + page.returned_edges + page.returned_containments <= 7
                    );
                    assert_eq!(page.boundary_node_ids, page.data.page_boundary_node_ids);
                    let present = page
                        .data
                        .nodes
                        .iter()
                        .map(|node| node.id.as_str())
                        .collect::<BTreeSet<_>>();
                    assert!(
                        page.data
                            .edges
                            .iter()
                            .all(|edge| present.contains(edge.source_id.as_str())
                                && present.contains(edge.target_id.as_str()))
                    );
                    assert!(
                        page.data
                            .containments
                            .iter()
                            .all(|edge| present.contains(edge.parent_id.as_str())
                                && present.contains(edge.child_id.as_str()))
                    );
                    for node in &page.data.nodes {
                        if node.page_role == "node_page" {
                            assert!(nodes.insert(node.id.clone()));
                        } else {
                            assert_eq!(node.page_role, "relationship_endpoint");
                        }
                    }
                    if pages == 1 {
                        assert_eq!(page, fetch(route, params.clone()));
                    }
                    edges.extend(page.data.edges);
                    containments.extend(page.data.containments);
                    pages += 1;
                    assert!(pages < 100);
                    if let Some(token) = page.next_page_token {
                        assert!(page.truncated);
                        params["page_token"] = json!(token);
                    } else {
                        assert!(!page.truncated);
                        break;
                    }
                }
                assert_eq!((nodes.len(), edges.len(), containments.len()), expected);
                params["page_token"] = Value::Null;
                let params: protocol::GraphParams = serde_json::from_value(params).unwrap();
                let complete = graph_page(
                    &context.model,
                    &graph_filter(&params.view, Some(&context)),
                    params.root_id.as_deref(),
                    1,
                    0,
                    usize::MAX,
                );
                let complete: protocol::GraphProjection =
                    serde_json::from_value(serde_json::to_value(complete.graph).unwrap()).unwrap();
                assert_eq!(
                    nodes,
                    complete.nodes.into_iter().map(|node| node.id).collect()
                );
                assert_eq!(edges, complete.edges);
                assert_eq!(containments, complete.containments);
            }
        }
    }

    #[test]
    fn canonical_graph_pages_bind_continuations_to_request_and_snapshot() {
        let dataset =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/ccsm/minimal.jsonl");
        let initialize = request(
            1,
            method::INITIALIZE,
            json!({
                "protocol_name": protocol::PROTOCOL_NAME,
                "supported_versions": protocol::SUPPORTED_VERSIONS,
                "client": {"name": "viewer", "version": "1"},
                "capabilities": {}
            }),
        );
        let open = request(2, method::OPEN, json!({"input": dataset}));
        let first = request(
            3,
            protocol::canonical_method::STRUCTURAL_GRAPH,
            json!({
                "session_id": "session-1",
                "revision": 1,
                "root_id": "repo",
                "depth": 2,
                "page_size": 1
            }),
        );
        let first_reply = replies(&[initialize.clone(), open.clone(), first]);
        let first_result = first_reply
            .iter()
            .find(|message| message.id == Some(RequestId::Number(3)))
            .unwrap()
            .result
            .as_ref()
            .unwrap();
        let token = first_result["next_page_token"].as_str().unwrap().to_owned();
        assert!(token.starts_with("elements-session-page-v2."));

        let second = request(
            4,
            protocol::canonical_method::STRUCTURAL_GRAPH,
            json!({
                "session_id": "session-1",
                "revision": 1,
                "root_id": "repo",
                "depth": 2,
                "page_size": 1,
                "page_token": token
            }),
        );
        let second_reply = replies(&[initialize.clone(), open.clone(), second]);
        assert!(
            second_reply
                .iter()
                .find(|message| message.id == Some(RequestId::Number(4)))
                .unwrap()
                .error
                .is_none()
        );

        let mismatched = request(
            5,
            protocol::canonical_method::STRUCTURAL_GRAPH,
            json!({
                "session_id": "session-1",
                "revision": 1,
                "root_id": "repo",
                "depth": 20,
                "page_size": 1,
                "page_token": first_result["next_page_token"]
            }),
        );
        let mismatched_reply = replies(&[initialize, open, mismatched]);
        let error = mismatched_reply
            .iter()
            .find(|message| message.id == Some(RequestId::Number(5)))
            .unwrap()
            .error
            .as_ref()
            .unwrap();
        assert_eq!(error.data.as_ref().unwrap().kind, "stale_state");
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn canonical_structural_current_dispatches_the_read_only_overlay() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir_all(root.path().join(".elements")).unwrap();
        fs::write(root.path().join("tracked.rs"), "pub fn tracked() {}\n").unwrap();
        let scaffold = root.path().join(".elements/elements.scaffold.jsonl");
        fs::write(
            &scaffold,
            "{\"record_type\":\"element\",\"id\":\"file:tracked\",\"kind\":\"file\",\"semantic_locator\":{\"kind\":\"file\",\"repo_relative_path\":\"tracked.rs\"}}\n",
        )
        .unwrap();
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

        let output = replies_in(
            &[
                request(
                    1,
                    method::INITIALIZE,
                    json!({
                        "protocol_name": protocol::PROTOCOL_NAME,
                        "supported_versions": protocol::SUPPORTED_VERSIONS,
                        "client": {"name": "viewer", "version": "1"},
                        "capabilities": {}
                    }),
                ),
                request(2, method::OPEN, json!({"input": scaffold})),
                request(
                    3,
                    protocol::canonical_method::STRUCTURAL_CURRENT,
                    json!({"session_id": "session-1", "revision": 1, "page_size": 1}),
                ),
            ],
            root.path().to_path_buf(),
        );
        let current = output
            .iter()
            .find(|message| message.id == Some(RequestId::Number(3)))
            .unwrap();
        assert!(current.error.is_none(), "{current:?}");
        assert_eq!(
            current.result.as_ref().unwrap()["data"]["result"]["completeness"],
            "indeterminate"
        );
        assert_eq!(
            current.result.as_ref().unwrap()["data"]["operation_id"],
            "structural.current"
        );
        let data = &current.result.as_ref().unwrap()["data"];
        assert_eq!(data["bounds"]["returned_items"], 1);
        assert!(data["bounds"]["truncated"].as_bool().unwrap());
        let continuation = data["continuation"].as_str().unwrap().to_owned();

        let paged = replies_in(
            &[
                request(
                    1,
                    method::INITIALIZE,
                    json!({
                        "protocol_name": protocol::PROTOCOL_NAME,
                        "supported_versions": protocol::SUPPORTED_VERSIONS,
                        "client": {"name": "viewer", "version": "1"},
                        "capabilities": {}
                    }),
                ),
                request(2, method::OPEN, json!({"input": scaffold})),
                request(
                    3,
                    protocol::canonical_method::STRUCTURAL_CURRENT,
                    json!({
                        "session_id": "session-1",
                        "revision": 1,
                        "page_size": 1,
                        "page_token": continuation
                    }),
                ),
                request(
                    4,
                    protocol::canonical_method::STRUCTURAL_CURRENT,
                    json!({
                        "session_id": "session-1",
                        "revision": 1,
                        "page_size": 1,
                        "page_token": "not-a-current-token"
                    }),
                ),
            ],
            root.path().to_path_buf(),
        );
        let next = paged
            .iter()
            .find(|message| message.id == Some(RequestId::Number(3)))
            .unwrap();
        assert!(next.error.is_none(), "{next:?}");
        assert_eq!(
            next.result.as_ref().unwrap()["data"]["bounds"]["returned_items"],
            1
        );
        let invalid = paged
            .iter()
            .find(|message| message.id == Some(RequestId::Number(4)))
            .unwrap();
        assert_eq!(
            invalid
                .error
                .as_ref()
                .unwrap()
                .data
                .as_ref()
                .unwrap()
                .details
                .as_ref()
                .unwrap()["code"],
            "STRUCTURAL_CONTINUATION_INVALID"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn canonical_assertion_queries_use_rust_owned_native_v6_authority() {
        let root = tempfile::tempdir().unwrap();
        let elements = root.path().join(".elements");
        fs::create_dir_all(&elements).unwrap();
        let dataset = elements.join("elements.scaffold.jsonl");
        fs::copy(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/ccsm/minimal.jsonl"),
            &dataset,
        )
        .unwrap();
        let v6_fixture = fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../testdata/specification-v6/wire-contracts.jsonl"),
        )
        .unwrap();
        let mut extra_observed: elements_schema::ObservedElementRecord = serde_json::from_str(
            v6_fixture
                .lines()
                .find(|line| line.contains(r#""record_type":"observed_element""#))
                .unwrap(),
        )
        .unwrap();
        extra_observed.id = elements_schema::V6Identity::new("el:extra").unwrap();
        extra_observed.revision_id =
            elements_schema::V6Identity::new("observed-element:extra:1").unwrap();
        extra_observed.name = Some("Open-world extra".into());
        extra_observed.applicability.scope_element_ids =
            vec![elements_schema::V6Identity::new("el:extra").unwrap()];
        extra_observed.content_witness = elements_schema::compute_v6_content_witness(
            &elements_schema::V6Record::ObservedElement(extra_observed.clone()),
        )
        .unwrap();
        fs::write(
            elements.join("elements.v6.jsonl"),
            format!(
                "{v6_fixture}{}\n",
                serde_json::to_string(&extra_observed).unwrap()
            ),
        )
        .unwrap();
        fs::write(elements.join("elements.changes.jsonl"), "").unwrap();
        fs::write(
            elements.join(elements_app::robot_reconcile::DEFAULT_INTENT_FILE),
            "{\"schema_version\":\"1.1\",\"record_type\":\"planned_element\",\"id\":\"plan:legacy\",\"provenance\":\"declared\",\"name\":\"Legacy compatibility\",\"specificity\":\"file\",\"lifecycle\":\"accepted\",\"realization\":\"expected\",\"mappings\":[]}\n",
        )
        .unwrap();
        let messages = [
            request(
                1,
                method::INITIALIZE,
                json!({
                    "protocol_name": protocol::PROTOCOL_NAME,
                    "supported_versions": {
                        "min": {"major": 1, "minor": 2},
                        "max": {"major": 1, "minor": 2}
                    },
                    "client": {"name": "native-v6-viewer", "version": "1"},
                    "capabilities": {"progressive_hierarchy": true}
                }),
            ),
            request(2, method::OPEN, json!({"input": dataset})),
            request(
                3,
                canonical_method::ARCHITECTURE_ASSERTION_LIST,
                json!({"session_id":"session-1","revision":1,"page_size":1}),
            ),
            request(
                4,
                canonical_method::ARCHITECTURE_ASSERTION_LIST,
                json!({
                    "session_id":"session-1",
                    "revision":1,
                    "page_size":1,
                    "page_token":"architecture-assertion-list-v1:1"
                }),
            ),
            request(
                5,
                canonical_method::ARCHITECTURE_ASSERTION_LIST,
                json!({
                    "session_id":"session-1",
                    "revision":1,
                    "filters":{"parent_id":"plan:system"}
                }),
            ),
            request(
                6,
                canonical_method::ARCHITECTURE_ASSERTION_SHOW,
                json!({
                    "session_id":"session-1",
                    "revision":1,
                    "id":"assertion:no-bypass"
                }),
            ),
            request(
                7,
                method::PLAN_HIERARCHY,
                json!({"session_id":"session-1","revision":1}),
            ),
            request(
                8,
                canonical_method::ARCHITECTURE_ASSERTION_SHOW,
                json!({
                    "session_id":"session-1",
                    "revision":1,
                    "id":"architecture:ellipsis:assertion-revision:function-placement:1"
                }),
            ),
            request(
                9,
                canonical_method::ARCHITECTURE_ASSERTION_LIST,
                json!({"session_id":"session-1","revision":99}),
            ),
            request(
                10,
                canonical_method::ARCHITECTURE_ASSERTION_LIST,
                json!({
                    "session_id":"session-1",
                    "revision":1,
                    "authority":{"v6_records":[]}
                }),
            ),
            request(
                11,
                canonical_method::ARCHITECTURE_ASSERTION_SHOW,
                json!({
                    "session_id":"session-1",
                    "revision":1,
                    "id":"assertion:missing",
                    "authority":{"v6_records":[]}
                }),
            ),
            request(
                12,
                canonical_method::ARCHITECTURE_ASSERTION_LIST,
                json!({
                    "session_id":"session-1",
                    "revision":1,
                    "filters":{
                        "parent_id":"plan:api",
                        "relationship_constraint":["prohibited"],
                        "evidence_state":["indeterminate"]
                    }
                }),
            ),
        ];
        let output = replies_in(&messages, root.path().to_path_buf());
        let reply = |id| {
            output
                .iter()
                .find(|message| message.id == Some(RequestId::Number(id)))
                .unwrap()
        };

        let first = reply(3)
            .result
            .as_ref()
            .unwrap_or_else(|| panic!("{:?}", reply(3).error));
        assert_eq!(
            first["data"]["schema_version"],
            protocol::ARCHITECTURE_ASSERTION_QUERY_SCHEMA_VERSION
        );
        assert_eq!(first["data"]["authority"], "native_v6");
        assert!(first["data"]["source_content_witness"].as_str().is_some());
        assert_eq!(first["data"]["items"].as_array().unwrap().len(), 1);
        assert_eq!(first["truncated"], true);
        assert_eq!(first["next_page_token"], "architecture-assertion-list-v1:1");
        assert!(
            first["data"]["items"]
                .as_array()
                .unwrap()
                .iter()
                .all(|item| {
                    item.get("raw_assertion").is_none()
                        || (item["raw_assertion"]["schema_version"] == "elements.intent/4.0"
                            && item["raw_assertion"]["assertion_id"] != "plan:legacy")
                })
        );
        let second = reply(4).result.as_ref().unwrap();
        assert_ne!(first["data"]["items"], second["data"]["items"]);

        let root_items = first["data"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .chain(second["data"]["items"].as_array().unwrap())
            .collect::<Vec<_>>();
        let system = root_items
            .iter()
            .find(|item| item["projection"]["assertion"]["assertion_id"] == "plan:system")
            .unwrap();
        assert_eq!(system["projection"]["total_children"], 2);
        assert_eq!(system["projection"]["constituent_children"], 1);
        assert_eq!(system["projection"]["constraint_children"], 1);
        assert_eq!(system["projection"]["children_truncated"], true);
        let unplanned = root_items
            .iter()
            .find(|item| item["projection"]["presentation_kind"] == "unplanned_constituent")
            .unwrap();
        assert!(unplanned.get("raw_assertion").is_none());
        assert_eq!(unplanned["raw_observed"]["id"], "el:extra");
        assert_eq!(
            unplanned["projection"]["relationship_constraint"],
            "unconstrained"
        );
        assert_eq!(unplanned["projection"]["normative"], false);
        assert_eq!(
            unplanned["projection"]["direct_conformance"]["evidence_state"],
            "not_evaluated"
        );

        let children = reply(5).result.as_ref().unwrap()["data"]["items"]
            .as_array()
            .unwrap()
            .clone();
        assert_eq!(children.len(), 2);
        let ellipsis = children
            .iter()
            .find(|item| item["projection"]["presentation_kind"] == "level_skip_ellipsis")
            .unwrap();
        assert_eq!(ellipsis["projection"]["presentation_only"], true);
        assert_eq!(ellipsis["projection"]["descendant_id"], "plan:function");
        let constraint = children
            .iter()
            .find(|item| item["projection"]["presentation_kind"] == "planned_constraint")
            .unwrap();
        assert_eq!(
            constraint["projection"]["assertion"]["assertion_id"],
            "assertion:members"
        );

        let shown = &reply(6).result.as_ref().unwrap()["data"]["items"][0];
        assert_eq!(
            shown["raw_assertion"]["id"],
            "assertion-revision:no-bypass:1"
        );
        assert_eq!(shown["projection"]["relationship_constraint"], "prohibited");
        assert_eq!(shown["projection"]["total_children"], 0);
        assert_eq!(shown["projection"]["constituent_children"], 0);
        assert_eq!(shown["projection"]["constraint_children"], 0);
        assert_eq!(shown["projection"]["direct_conformance"]["aspect"], "local");
        assert_eq!(
            shown["projection"]["aggregate_conformance"]["aspect"],
            "aggregate"
        );
        assert_eq!(
            shown["projection"]["direct_conformance"]["evidence_state"],
            "indeterminate"
        );

        let legacy = &reply(7).result.as_ref().unwrap()["items"][0];
        assert_eq!(legacy["id"], "plan:legacy");
        let ellipsis_error = reply(8).error.as_ref().unwrap();
        assert_eq!(ellipsis_error.data.as_ref().unwrap().kind, "invalid_input");
        assert_eq!(
            ellipsis_error
                .data
                .as_ref()
                .unwrap()
                .details
                .as_ref()
                .unwrap()["presentation_kind"],
            "level_skip_ellipsis"
        );
        assert_eq!(
            reply(9).error.as_ref().unwrap().code,
            error_code::REVISION_CONFLICT
        );
        assert_eq!(
            reply(10).result.as_ref().unwrap()["data"]["items"],
            json!([])
        );
        assert_eq!(
            reply(11)
                .error
                .as_ref()
                .unwrap()
                .data
                .as_ref()
                .unwrap()
                .kind,
            "not_found"
        );
        let filtered = reply(12).result.as_ref().unwrap()["data"]["items"]
            .as_array()
            .unwrap();
        assert_eq!(filtered.len(), 1);
        assert_eq!(
            filtered[0]["projection"]["assertion"]["assertion_id"],
            "assertion:no-bypass"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn semantic_members_page_as_rust_owned_assertion_hierarchy() {
        let root = tempfile::tempdir().unwrap();
        let elements = root.path().join(".elements");
        fs::create_dir_all(&elements).unwrap();
        let dataset = elements.join("elements.scaffold.jsonl");
        fs::copy(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/ccsm/minimal.jsonl"),
            &dataset,
        )
        .unwrap();
        let fixture = fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../testdata/specification-v6/wire-contracts.jsonl"),
        )
        .unwrap();
        let template_records = fixture
            .lines()
            .map(|line| serde_json::from_str::<elements_schema::V6Record>(line).unwrap())
            .collect::<Vec<_>>();
        let parent_template = template_records
            .iter()
            .find_map(|record| match record {
                elements_schema::V6Record::PlannedAssertion(value)
                    if value.assertion_id.as_str() == "plan:system" =>
                {
                    Some(value.clone())
                }
                _ => None,
            })
            .unwrap();
        let relationship_template = template_records
            .iter()
            .find_map(|record| match record {
                elements_schema::V6Record::PlannedAssertion(value)
                    if value.assertion_id.as_str() == "assertion:no-bypass" =>
                {
                    Some(value.clone())
                }
                _ => None,
            })
            .unwrap();
        let mut planned = vec![parent_template.clone()];
        for index in 1..=3 {
            let child_id = format!("plan:application-child-{index}");
            let mut child = parent_template.clone();
            child.assertion_id = elements_schema::V6Identity::new(&child_id).unwrap();
            child.id = elements_schema::V6Identity::new(format!(
                "assertion-revision:application-child-{index}:1"
            ))
            .unwrap();
            child.rationale = format!("Application child {index}");
            child.content_witness =
                elements_schema::ContentWitness::new(format!("sha256:{}", "0".repeat(64))).unwrap();
            child.content_witness = elements_schema::compute_v6_content_witness(
                &elements_schema::V6Record::PlannedAssertion(child.clone()),
            )
            .unwrap();

            let mut membership = relationship_template.clone();
            membership.assertion_id = elements_schema::V6Identity::new(format!(
                "assertion:application-child-{index}-member"
            ))
            .unwrap();
            membership.id = elements_schema::V6Identity::new(format!(
                "assertion-revision:application-child-{index}-member:1"
            ))
            .unwrap();
            membership.rationale = format!("Application child {index} is a semantic member");
            if index == 1 {
                membership.lifecycle = elements_schema::AssertionLifecycle::Proposed;
                membership.lifecycle_decision = None;
            }
            let elements_schema::PlannedAssertionTarget::Relationship {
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
            *source = serde_json::from_value(json!({"planned_element_id": child_id})).unwrap();
            *target = serde_json::from_value(json!({"planned_element_id": "plan:system"})).unwrap();
            *relationship_type_id = Some(
                elements_schema::RelationshipTypeId::new("elements.core/semantic_member_of")
                    .unwrap(),
            );
            *strength = elements_schema::AssertionStrength::Required;
            *match_semantics = elements_schema::RelationshipMatch::Direct;
            membership.content_witness =
                elements_schema::ContentWitness::new(format!("sha256:{}", "0".repeat(64))).unwrap();
            membership.content_witness = elements_schema::compute_v6_content_witness(
                &elements_schema::V6Record::PlannedAssertion(membership.clone()),
            )
            .unwrap();
            planned.extend([child, membership]);
        }
        let mut cardinality = relationship_template.clone();
        cardinality.assertion_id =
            elements_schema::V6Identity::new("assertion:system-members-exhaustive").unwrap();
        cardinality.id =
            elements_schema::V6Identity::new("assertion-revision:system-members-exhaustive:1")
                .unwrap();
        cardinality.rationale = "System membership is exhaustive".into();
        cardinality.target = serde_json::from_value(json!({
            "kind": "cardinality",
            "subject": {"planned_element_id": "plan:system"},
            "relationship_type_id": "elements.core/semantic_member_of",
            "direction": "incoming",
            "minimum": 3,
            "maximum": 3,
            "membership": "exhaustive"
        }))
        .unwrap();
        cardinality.content_witness =
            elements_schema::ContentWitness::new(format!("sha256:{}", "0".repeat(64))).unwrap();
        cardinality.content_witness = elements_schema::compute_v6_content_witness(
            &elements_schema::V6Record::PlannedAssertion(cardinality.clone()),
        )
        .unwrap();
        planned.push(cardinality);
        let mut authority = String::new();
        for assertion in planned {
            authority.push_str(&serde_json::to_string(&assertion).unwrap());
            authority.push('\n');
        }
        fs::write(elements.join("elements.v6.jsonl"), authority).unwrap();
        fs::write(elements.join("elements.changes.jsonl"), "").unwrap();

        let messages = [
            request(
                1,
                method::INITIALIZE,
                json!({"protocol_name":protocol::PROTOCOL_NAME,"supported_versions":{"min":{"major":1,"minor":2},"max":{"major":1,"minor":2}},"client":{"name":"viewer","version":"1"},"capabilities":{"progressive_hierarchy":true}}),
            ),
            request(2, method::OPEN, json!({"input":dataset})),
            request(
                3,
                canonical_method::ARCHITECTURE_ASSERTION_LIST,
                json!({"session_id":"session-1","revision":1,"page_size":2}),
            ),
            request(
                5,
                canonical_method::ARCHITECTURE_ASSERTION_LIST,
                json!({"session_id":"session-1","revision":1,"filters":{"parent_id":"plan:system","presentation_kind":["planned_constituent"]},"page_size":2}),
            ),
            request(
                6,
                canonical_method::ARCHITECTURE_ASSERTION_LIST,
                json!({"session_id":"session-1","revision":1,"filters":{"parent_id":"plan:system","presentation_kind":["planned_constituent"]},"page_size":2,"page_token":"architecture-assertion-list-v1:2"}),
            ),
            request(
                7,
                canonical_method::ARCHITECTURE_ASSERTION_LIST,
                json!({"session_id":"session-1","revision":1,"filters":{"parent_id":"plan:system","presentation_kind":["planned_constraint"]}}),
            ),
            request(
                8,
                canonical_method::ARCHITECTURE_ASSERTION_LIST,
                json!({"session_id":"session-1","revision":1,"filters":{"parent_id":"plan:application-child-1","presentation_kind":["planned_constraint"]}}),
            ),
            request(
                9,
                canonical_method::ARCHITECTURE_ASSERTION_LIST,
                json!({"session_id":"session-1","revision":1,"filters":{"parent_id":"plan:application-child-2","presentation_kind":["planned_constraint"]}}),
            ),
            request(
                10,
                canonical_method::ARCHITECTURE_ASSERTION_LIST,
                json!({"session_id":"session-1","revision":1,"filters":{"parent_id":"plan:application-child-3","presentation_kind":["planned_constraint"]}}),
            ),
        ];
        let (output, profile) = replies_profiled_in(&messages, root.path().to_path_buf());
        assert_eq!(profile.len(), 7);
        assert!(profile.iter().all(|record| {
            record["schema_version"] == SESSION_PERFORMANCE_SCHEMA_VERSION
                && record["method"] == canonical_method::ARCHITECTURE_ASSERTION_LIST
                && record["stages_us"]["authority"].as_u64().is_some()
                && record["stages_us"]["projection"].as_u64().is_some()
                && record["stages_us"]["paging"].as_u64().is_some()
                && record["stages_us"]["response_write"].as_u64().is_some()
                && record["counts"]["v6_records"].as_u64().is_some()
                && record["counts"]["returned_items"].as_u64().is_some()
                && record["counts"]["projection_candidates"].as_u64().is_some()
                && record["counts"]["lightweight_matches"].as_u64().is_some()
                && record["counts"]["wire_items_materialized"]
                    .as_u64()
                    .is_some()
                && record["counts"]["authority_cache_hit"].as_u64().is_some()
        }));
        assert_eq!(profile[0]["counts"]["authority_cache_hit"], 0);
        assert_eq!(profile[0]["counts"]["derived_index_cache_hit"], 0);
        assert_eq!(profile[0]["counts"]["derived_index_builds"], 1);
        assert!(
            profile
                .iter()
                .skip(1)
                .all(|record| record["counts"]["authority_cache_hit"] == 1)
        );
        assert!(profile.iter().skip(1).all(|record| {
            record["counts"]["derived_index_cache_hit"] == 1
                && record["counts"]["derived_index_builds"] == 0
        }));
        assert!(profile.iter().all(|record| {
            let candidates = record["counts"]["projection_candidates"].as_u64();
            let matches = record["counts"]["lightweight_matches"].as_u64();
            let materialized = record["counts"]["wire_items_materialized"].as_u64();
            candidates.zip(matches).zip(materialized).is_some_and(
                |((candidates, matches), materialized)| {
                    candidates >= matches && matches >= materialized
                },
            )
        }));
        assert!(profile.iter().any(|record| {
            record["counts"]["lightweight_matches"]
                .as_u64()
                .zip(record["counts"]["wire_items_materialized"].as_u64())
                .is_some_and(|(matches, materialized)| matches > materialized)
        }));
        let result = |id| {
            output
                .iter()
                .find(|message| message.id == Some(RequestId::Number(id)))
                .unwrap()
                .result
                .as_ref()
                .unwrap()
        };
        let roots = result(3)["data"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .collect::<Vec<_>>();
        let parent = roots
            .iter()
            .find(|item| item["projection"]["assertion"]["assertion_id"] == "plan:system")
            .unwrap();
        assert_eq!(parent["projection"]["total_children"], 4);
        assert_eq!(parent["projection"]["constituent_children"], 3);
        assert_eq!(parent["projection"]["constraint_children"], 1);
        assert_eq!(parent["projection"]["children_truncated"], true);
        let children = result(5)["data"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .chain(result(6)["data"]["items"].as_array().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(children.len(), 3);
        assert!(
            children
                .iter()
                .all(|item| item["projection"]["parent_id"] == "plan:system"
                    && item["raw_assertion"]["target"]["kind"] == "node")
        );
        assert_eq!(
            result(5)["next_page_token"],
            "architecture-assertion-list-v1:2"
        );
        assert_eq!(result(6)["truncated"], false);
        let expected_constraints = [
            (7, "assertion:system-members-exhaustive"),
            (8, "assertion:application-child-1-member"),
            (9, "assertion:application-child-2-member"),
            (10, "assertion:application-child-3-member"),
        ];
        for (request_id, expected_assertion_id) in expected_constraints {
            let constraints = result(request_id)["data"]["items"].as_array().unwrap();
            assert_eq!(constraints.len(), 1);
            assert_eq!(
                constraints[0]["projection"]["assertion"]["assertion_id"],
                expected_assertion_id
            );
            assert_eq!(
                constraints[0]["raw_assertion"]["assertion_id"],
                expected_assertion_id
            );
            assert_ne!(constraints[0]["projection"]["parent_id"], Value::Null);
            if request_id == 8 {
                assert_eq!(constraints[0]["projection"]["lifecycle"], "proposed");
                assert_eq!(constraints[0]["projection"]["normative"], false);
            }
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn generated_native_assertion_corpus_reports_proportional_query_work() {
        const OBSERVED_COUNT: usize = 6_500;
        let test_started = Instant::now();
        let mut stages_us = BTreeMap::new();
        let stage_started = Instant::now();
        let root = tempfile::tempdir().unwrap();
        let elements = root.path().join(".elements");
        fs::create_dir_all(&elements).unwrap();
        let dataset = elements.join("elements.scaffold.jsonl");
        fs::copy(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/ccsm/minimal.jsonl"),
            &dataset,
        )
        .unwrap();
        let mut records = include_str!("../../../testdata/specification-v6/wire-contracts.jsonl")
            .lines()
            .map(|line| serde_json::from_str::<elements_schema::V6Record>(line).unwrap())
            .collect::<Vec<_>>();
        let observed_template = records
            .iter()
            .find_map(|record| match record {
                elements_schema::V6Record::ObservedElement(value) => Some(value.clone()),
                _ => None,
            })
            .unwrap();
        stages_us.insert("fixture_setup", elapsed_us(stage_started));
        let stage_started = Instant::now();
        for index in 0..OBSERVED_COUNT {
            let mut observed = observed_template.clone();
            observed.id =
                elements_schema::V6Identity::new(format!("el:generated-{index}")).unwrap();
            observed.revision_id =
                elements_schema::V6Identity::new(format!("observed:generated-{index}:1")).unwrap();
            observed.name = Some(format!("Generated {index}"));
            observed.applicability.scope_element_ids = vec![observed.id.clone()];
            observed.content_witness = elements_schema::compute_v6_content_witness(
                &elements_schema::V6Record::ObservedElement(observed.clone()),
            )
            .unwrap();
            records.push(elements_schema::V6Record::ObservedElement(observed));
        }
        stages_us.insert("corpus_generation", elapsed_us(stage_started));
        let stage_started = Instant::now();
        let mut authority = records
            .iter()
            .map(|record| serde_json::to_string(record).unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        authority.push('\n');
        stages_us.insert("corpus_serialization", elapsed_us(stage_started));
        let authority_bytes = authority.len();
        let stage_started = Instant::now();
        fs::write(elements.join("elements.v6.jsonl"), authority).unwrap();
        fs::write(elements.join("elements.changes.jsonl"), "").unwrap();
        stages_us.insert("corpus_write", elapsed_us(stage_started));

        let messages = [
            request(
                1,
                method::INITIALIZE,
                json!({
                    "protocol_name": protocol::PROTOCOL_NAME,
                    "supported_versions": {"min":{"major":1,"minor":2},"max":{"major":1,"minor":2}},
                    "client": {"name":"generated-corpus","version":"1"},
                    "capabilities": {}
                }),
            ),
            request(2, method::OPEN, json!({"input": dataset})),
            request(
                3,
                canonical_method::ARCHITECTURE_ASSERTION_LIST,
                json!({"session_id":"session-1","revision":1,"page_size":128}),
            ),
            request(
                4,
                canonical_method::ARCHITECTURE_ASSERTION_SHOW,
                json!({"session_id":"session-1","revision":1,"id":"el:generated-6499"}),
            ),
        ];
        let stage_started = Instant::now();
        let (output, profile) = replies_profiled_in(&messages, root.path().to_path_buf());
        stages_us.insert("session_requests", elapsed_us(stage_started));
        eprintln!(
            "{}",
            json!({
                "schema_version": "elements.native-assertion-corpus-profile/1.0",
                "records": records.len(),
                "authority_bytes": authority_bytes,
                "stages_us": stages_us,
                "session_profile": profile,
                "total_us": elapsed_us(test_started),
            })
        );
        let list = output
            .iter()
            .find(|message| message.id == Some(RequestId::Number(3)))
            .unwrap()
            .result
            .as_ref()
            .unwrap();
        let show = output
            .iter()
            .find(|message| message.id == Some(RequestId::Number(4)))
            .unwrap()
            .result
            .as_ref()
            .unwrap();
        assert_eq!(list["data"]["items"].as_array().unwrap().len(), 128);
        assert_eq!(show["data"]["items"].as_array().unwrap().len(), 1);
        assert_eq!(
            list["data"]["source_content_witness"],
            show["data"]["source_content_witness"]
        );
        assert_eq!(
            list["next_page_token"],
            "architecture-assertion-list-v1:128"
        );
        assert_eq!(profile.len(), 2);
        assert_eq!(profile[0]["counts"]["derived_index_builds"], 1);
        assert!(profile[0]["counts"]["raw_observed"].as_u64().unwrap() > OBSERVED_COUNT as u64);
        assert_eq!(profile[1]["counts"]["derived_index_cache_hit"], 1);
        assert_eq!(profile[1]["counts"]["projection_cache_hit"], 1);
        assert!(
            profile[0]["counts"]["projection_candidates"]
                .as_u64()
                .unwrap()
                >= OBSERVED_COUNT as u64
        );
        assert_eq!(profile[0]["counts"]["wire_items_materialized"], 128);
        assert_eq!(profile[1]["counts"]["lookup_candidates"], 1);
        assert_eq!(profile[1]["counts"]["projection_candidates"], 1);
        assert_eq!(profile[1]["counts"]["wire_items_materialized"], 1);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn native_v3_change_reconciliation_and_explanation_preserve_exact_history() {
        let root = tempfile::tempdir().unwrap();
        let elements = root.path().join(".elements");
        fs::create_dir_all(&elements).unwrap();
        let dataset = elements.join("elements.scaffold.jsonl");
        fs::copy(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/ccsm/minimal.jsonl"),
            &dataset,
        )
        .unwrap();
        fs::copy(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../testdata/specification-v6/wire-contracts.jsonl"),
            elements.join("elements.v6.jsonl"),
        )
        .unwrap();

        let fixture = include_str!("../../../testdata/specification-v6/change-anchors.jsonl");
        let mut change: Value = serde_json::from_str(fixture.lines().nth(1).unwrap()).unwrap();
        change["reconciliation_anchors"] = json!([{
            "reconciliation_id": "reconciliation:system-local",
            "reconciliation_revision_id": "reconciliation-revision:system-local:1",
            "reconciliation_content_witness": "sha256:252050e49a4d6aa602835dd65b244ce00b5038ef24583ee45fb7288ab180914a"
        }]);
        change["provenance"] = json!("managed");
        change["bead_refs"] = json!([{
            "reference_version": "4.0",
            "provider": "beads",
            "record_kind": "issue",
            "native_id": "work:v6-relationship"
        }]);
        change["applicability"] = json!({
            "status": "applicable",
            "project_id": "project:test",
            "repository": "fixture",
            "commit": "abc123"
        });
        let amendment: Value = serde_json::from_str(fixture.lines().nth(10).unwrap()).unwrap();
        let ledger_path = elements.join("elements.changes.jsonl");
        fs::write(
            &ledger_path,
            format!(
                "{}\n{}\n",
                serde_json::to_string(&change).unwrap(),
                serde_json::to_string(&amendment).unwrap()
            ),
        )
        .unwrap();
        let change_id = ElementChangeId::new("change:v6-relationship").unwrap();
        let inspection = change_ledger::inspect(&ledger_path, Some(&change_id), None).unwrap();
        let source_witness = change_history_content_witness(&inspection.records).unwrap();
        let continuation = encode_change_inspect_token(&source_witness, change_id.as_str(), 1);

        let messages = [
            request(
                1,
                method::INITIALIZE,
                json!({
                    "protocol_name": protocol::PROTOCOL_NAME,
                    "supported_versions": {
                        "min": {"major": 1, "minor": 2},
                        "max": {"major": 1, "minor": 2}
                    },
                    "client": {"name": "native-v3-viewer", "version": "1"},
                    "capabilities": {}
                }),
            ),
            request(2, method::OPEN, json!({"input": dataset})),
            request(
                3,
                canonical_method::ARCHITECTURE_RECONCILIATION_LIST,
                json!({
                    "session_id": "session-1",
                    "revision": 1,
                    "filters": {
                        "revision_ids": ["reconciliation-revision:system-local:1"],
                        "aspects": ["local"],
                        "states": ["satisfied"]
                    },
                    "page_size": 1
                }),
            ),
            request(
                4,
                method::V6_EXPLAIN_VIOLATION,
                json!({
                    "session_id": "session-1",
                    "revision": 1,
                    "request": {
                        "schema_version": workflow_v6::WORKFLOW_SCHEMA_VERSION,
                        "detail": "expert",
                        "operation": "explain_violation",
                        "reconciliation_revision_id":
                            "reconciliation-revision:system-local:1"
                    }
                }),
            ),
            request(
                5,
                canonical_method::CHANGE_INSPECT,
                json!({
                    "session_id": "session-1",
                    "revision": 1,
                    "id": "change:v6-relationship",
                    "project_id": "project:test",
                    "page_size": 1
                }),
            ),
            request(
                6,
                canonical_method::CHANGE_INSPECT,
                json!({
                    "session_id": "session-1",
                    "revision": 1,
                    "id": "change:v6-relationship",
                    "project_id": "project:test",
                    "page_size": 1,
                    "page_token": continuation
                }),
            ),
        ];
        let output = replies_in(&messages, root.path().to_path_buf());
        let reply = |id| {
            output
                .iter()
                .find(|message| message.id == Some(RequestId::Number(id)))
                .unwrap()
        };

        let reconciliation = reply(3).result.as_ref().unwrap();
        assert_eq!(reconciliation["authority"], "native_v6");
        assert_eq!(reconciliation["items"].as_array().unwrap().len(), 1);
        assert_eq!(
            reconciliation["items"][0]["record"]["revision_id"],
            "reconciliation-revision:system-local:1"
        );
        assert_eq!(reconciliation["items"][0]["hard_gate"], true);

        let explanation = &reply(4).result.as_ref().unwrap()["data"];
        assert_eq!(
            explanation["authority"]["causal_metadata_record_families"],
            json!(["element_change", "bead_reference"])
        );
        assert!(
            !explanation["authority"]["authoritative_record_families"]
                .as_array()
                .unwrap()
                .contains(&json!("bead_reference"))
        );
        let explanation_items = explanation["items"].as_array().unwrap();
        assert!(explanation_items.iter().any(|item| {
            item["kind"] == "element_change"
                && item["value"]["record_type"] == "element_change"
                && item["value"]["change_id"] == "change:v6-relationship"
        }));
        assert!(explanation_items.iter().any(|item| {
            item["kind"] == "element_change"
                && item["value"]["record_type"] == "change_amendment"
                && item["value"]["amendment_id"] == "amendment:v6-invalid"
        }));

        let first = reply(5).result.as_ref().unwrap();
        assert_eq!(first["data"]["schema_version"], "elements.change/3.0");
        assert_eq!(first["data"]["availability"], "invalidated");
        assert_eq!(first["data"]["invalidated"], true);
        assert_eq!(
            first["data"]["applicability_context"]["project_id"],
            "project:test"
        );
        assert_eq!(
            first["data"]["affected_observed_targets"][0]["target_kind"],
            "relationship"
        );
        assert_eq!(
            first["data"]["planned_assertion_anchors"][0]["assertion_revision_id"],
            "assertion-revision:relationship:1"
        );
        assert_eq!(
            first["data"]["correspondence_anchors"][0]["correspondence_revision_id"],
            "correspondence-revision:relationship:1"
        );
        assert_eq!(
            first["data"]["reconciliation_anchors"][0]["reconciliation_revision_id"],
            "reconciliation-revision:system-local:1"
        );
        assert_eq!(
            first["data"]["bead_refs_semantics"],
            "causal_change_metadata_only"
        );
        assert_eq!(
            first["data"]["bead_refs"][0]["native_id"],
            "work:v6-relationship"
        );
        assert_eq!(first["history_records"].as_array().unwrap().len(), 1);
        assert_eq!(first["total_history_records"], 2);
        assert_eq!(first["truncated"], true);
        assert_eq!(first["source_content_witness"], source_witness);

        let second = reply(6).result.as_ref().unwrap();
        assert_eq!(second["history_records"].as_array().unwrap().len(), 1);
        assert_eq!(
            second["history_records"][0]["amendment_id"],
            "amendment:v6-invalid"
        );
        assert_eq!(second["truncated"], false);
        assert_eq!(second["next_page_token"], Value::Null);

        let stale = decode_change_inspect_token(
            first["next_page_token"].as_str(),
            &format!("sha256:{}", "0".repeat(64)),
            change_id.as_str(),
        )
        .unwrap_err();
        assert_eq!(stale.kind, elements_app::ErrorKind::StaleState);
    }

    #[test]
    fn every_advertised_canonical_session_route_reaches_a_handler() {
        let capabilities = structural_operation_capabilities();
        let mut messages = vec![request(
            1,
            method::INITIALIZE,
            json!({
                "protocol_name": protocol::PROTOCOL_NAME,
                "supported_versions": protocol::SUPPORTED_VERSIONS,
                "client": {"name": "viewer", "version": "1"},
                "capabilities": {}
            }),
        )];
        for (offset, capability) in capabilities.iter().enumerate() {
            messages.push(request(
                i64::try_from(offset).unwrap() + 2,
                capability
                    .canonical_transport
                    .strip_prefix("session:")
                    .unwrap(),
                json!({}),
            ));
        }

        let output = replies(&messages);
        for (offset, capability) in capabilities.iter().enumerate() {
            let response = output
                .iter()
                .find(|message| {
                    message.id == Some(RequestId::Number(i64::try_from(offset).unwrap() + 2))
                })
                .unwrap();
            assert_ne!(
                response.error.as_ref().map(|error| error.code),
                Some(error_code::METHOD_NOT_FOUND),
                "{} was advertised but did not dispatch",
                capability.canonical_transport
            );
        }
    }

    #[test]
    fn oversized_operation_body_is_framed_and_does_not_poison_the_session() {
        let params = oversized_params(operation_registry::MAX_OPERATION_INPUT_BYTES);
        let observed_bytes = serde_json::to_vec(&params).unwrap().len();
        let output = replies(&[
            initialize_request(1),
            request(2, canonical_method::STRUCTURAL_SUMMARY, params),
            request(3, method::SHUTDOWN, json!({})),
        ]);
        let rejected = output
            .iter()
            .find(|message| message.id == Some(RequestId::Number(2)))
            .unwrap();
        let error = rejected.error.as_ref().unwrap();
        assert_eq!(error.code, elements_app::ErrorKind::InvalidInput.code());
        let data = error.data.as_ref().unwrap();
        assert_eq!(data.kind, "invalid_input");
        assert!(!data.retryable);
        assert_eq!(
            data.details.as_ref().unwrap(),
            &json!({
                "error_code": operation_registry::REQUEST_LIMIT_CONTRACT.oversize_error_code,
                "maximum_bytes": operation_registry::MAX_OPERATION_INPUT_BYTES.to_string(),
                "observed_bytes": observed_bytes.to_string(),
                "operation": OperationId::StructuralSummary.as_str(),
            })
        );
        let shutdown = output
            .iter()
            .find(|message| message.id == Some(RequestId::Number(3)))
            .unwrap();
        assert!(shutdown.error.is_none());
    }

    #[test]
    fn session_params_limit_counts_canonical_reencoding() {
        let params: Value = serde_json::from_str(r#"{ "z": 1, "a": 2 }"#).unwrap();
        let canonical = serde_json::to_vec(&params).unwrap();
        assert_eq!(
            canonical_session_params_size(&params).unwrap(),
            canonical.len()
        );
        assert_eq!(canonical, br#"{"a":2,"z":1}"#);
    }

    #[test]
    fn operation_specific_exception_and_compatibility_alias_share_registry_bounds() {
        let default_params = oversized_params(operation_registry::MAX_OPERATION_INPUT_BYTES);
        let exception_params = default_params.clone();
        let intent_set_maximum = operation_registry::MAX_INTENT_SET_PLAN_INPUT_BYTES;
        let output = replies(&[
            initialize_request(1),
            request(2, canonical_method::STRUCTURAL_SUMMARY, default_params),
            request(3, method::HIERARCHY, exception_params),
            request(
                4,
                "architecture.intent_set.transaction.plan",
                params_with_encoded_size(intent_set_maximum),
            ),
            request(
                5,
                "architecture.intent_set.transaction.plan",
                oversized_params(intent_set_maximum),
            ),
            request(6, method::SHUTDOWN, json!({})),
        ]);

        for id in [2, 3] {
            let response = output
                .iter()
                .find(|message| message.id == Some(RequestId::Number(id)))
                .unwrap();
            let details = response.error.as_ref().unwrap().data.as_ref().unwrap();
            assert_eq!(details.kind, "invalid_input");
            assert_eq!(
                details.details.as_ref().unwrap()["operation"],
                OperationId::StructuralSummary.as_str()
            );
        }

        let intent_set = output
            .iter()
            .find(|message| message.id == Some(RequestId::Number(4)))
            .unwrap();
        let intent_set_error = intent_set.error.as_ref().unwrap();
        assert_ne!(
            intent_set_error.code,
            elements_app::ErrorKind::InvalidInput.code()
        );
        assert_ne!(
            intent_set_error
                .data
                .as_ref()
                .and_then(|data| data.details.as_ref())
                .and_then(|details| details.get("error_code"))
                .and_then(Value::as_str),
            Some("input_too_large")
        );

        let oversized_intent_set = output
            .iter()
            .find(|message| message.id == Some(RequestId::Number(5)))
            .unwrap();
        let details = oversized_intent_set
            .error
            .as_ref()
            .unwrap()
            .data
            .as_ref()
            .unwrap()
            .details
            .as_ref()
            .unwrap();
        assert_eq!(details["error_code"], "input_too_large");
        assert_eq!(details["maximum_bytes"], intent_set_maximum.to_string());
        assert_eq!(
            details["observed_bytes"],
            (intent_set_maximum + 1).to_string()
        );
        assert!(
            output
                .iter()
                .find(|message| message.id == Some(RequestId::Number(6)))
                .unwrap()
                .error
                .is_none()
        );
    }

    #[test]
    fn cancellation_traffic_preempts_an_oversized_operation_request() {
        let output = replies(&[
            initialize_request(1),
            request(2, method::CANCEL, json!({"id": 3})),
            request(
                3,
                canonical_method::STRUCTURAL_SUMMARY,
                oversized_params(operation_registry::MAX_OPERATION_INPUT_BYTES),
            ),
            request(4, method::SHUTDOWN, json!({})),
        ]);
        let cancelled = output
            .iter()
            .find(|message| message.id == Some(RequestId::Number(3)))
            .unwrap();
        assert_eq!(
            cancelled.error.as_ref().unwrap().code,
            error_code::REQUEST_CANCELLED
        );
        assert!(
            output
                .iter()
                .find(|message| message.id == Some(RequestId::Number(4)))
                .unwrap()
                .error
                .is_none()
        );
    }

    #[test]
    fn handshake_progress_shutdown_and_exit_are_framed() {
        let messages = [
            request(
                1,
                method::INITIALIZE,
                json!({"protocol_name": protocol::PROTOCOL_NAME, "supported_versions": protocol::SUPPORTED_VERSIONS, "client":{"name":"test","version":"1"}, "capabilities":{"progress_events":true}}),
            ),
            request(2, method::SHUTDOWN, json!({})),
            Message {
                jsonrpc: JSON_RPC.into(),
                id: None,
                method: Some(method::EXIT.into()),
                params: None,
                result: None,
                error: None,
            },
        ];
        let mut output = Vec::new();
        Server::new(&mut output, PathBuf::from("."))
            .run(&mut BufReader::new(Cursor::new(input(&messages))))
            .unwrap();
        let mut reader = BufReader::new(Cursor::new(output));
        let first = read_frame(&mut reader).unwrap().unwrap();
        assert_eq!(
            first.method.as_deref(),
            Some(event::INITIALIZATION_PROGRESS)
        );
        let second = read_frame(&mut reader).unwrap().unwrap();
        assert_eq!(second.id, Some(RequestId::Number(1)));
        let third = read_frame(&mut reader).unwrap().unwrap();
        assert_eq!(third.id, Some(RequestId::Number(2)));
        assert!(read_frame(&mut reader).unwrap().is_none());
    }

    #[test]
    fn byte_bounded_admission_reads_cancellation_behind_ordinary_traffic() {
        let first = request(1, "test/ordinary", json!({"padding": "x".repeat(128)}));
        let maximum_queue_bytes = serde_json::to_vec(&first).unwrap().len();
        let messages = [
            first,
            request(2, "test/ordinary", json!({"padding": "x".repeat(128)})),
            request(3, "test/ordinary", json!({"padding": "x".repeat(128)})),
            Message {
                jsonrpc: JSON_RPC.into(),
                id: None,
                method: Some(method::CANCEL.into()),
                params: Some(json!({"id": 1})),
                result: None,
                error: None,
            },
        ];
        let (sender, receiver) = mpsc::sync_channel(REQUEST_QUEUE_CAPACITY);
        let cancelled = Arc::new(Mutex::new(BTreeSet::new()));
        let pending = Arc::new(Mutex::new(BTreeSet::new()));
        let queued_bytes = Arc::new(Mutex::new(0_usize));
        read_request_stream(
            &mut BufReader::new(Cursor::new(input(&messages))),
            &sender,
            &cancelled,
            &pending,
            &queued_bytes,
            maximum_queue_bytes,
        )
        .unwrap();

        assert!(
            cancelled.lock().unwrap().contains(&RequestId::Number(1)),
            "cancellation behind saturated ordinary traffic must be observed by the reader"
        );
        assert_eq!(*queued_bytes.lock().unwrap(), maximum_queue_bytes);
        let queued = receiver.try_iter().collect::<Vec<_>>();
        assert_eq!(queued.len(), 3);
        assert!(matches!(queued[0], QueuedRequest::Admitted { .. }));
        for rejected in &queued[1..] {
            let QueuedRequest::Rejected { error, .. } = rejected else {
                panic!("requests beyond the byte budget must be lightweight rejections");
            };
            assert_eq!(error.details["error_code"], "request_queue_full");
        }
    }

    #[test]
    fn frame_reader_bounds_header_lines_and_aggregate_headers() {
        let oversized_line = [b"Content-Length: ".as_slice(), &vec![b'1'; 8 * 1024]].concat();
        let error = read_frame(&mut BufReader::new(Cursor::new(oversized_line)))
            .expect_err("oversized header line must be rejected");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(error.to_string(), "session header line too large");

        let header_line = [b"X: ".to_vec(), vec![b'X'; 8 * 1024 - 4], b"\n".to_vec()].concat();
        let oversized_headers = header_line.repeat(9);
        let error = read_frame(&mut BufReader::new(Cursor::new(oversized_headers)))
            .expect_err("oversized aggregate headers must be rejected");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(error.to_string(), "session headers too large");
    }

    #[test]
    fn frame_reader_accepts_the_shared_transport_ceiling() {
        assert_eq!(
            protocol::MAX_FRAME_BYTES,
            operation_registry::MAX_SESSION_FRAME_BYTES
        );
        let payload_prefix = br#"{"jsonrpc":"2.0"}"#;
        let mut payload = Vec::with_capacity(protocol::MAX_FRAME_BYTES);
        payload.extend_from_slice(payload_prefix);
        payload.resize(protocol::MAX_FRAME_BYTES, b' ');
        let mut framed =
            format!("Content-Length: {}\r\n\r\n", protocol::MAX_FRAME_BYTES).into_bytes();
        framed.extend_from_slice(&payload);

        let message = read_frame(&mut BufReader::new(Cursor::new(framed)))
            .expect("boundary frame should be readable")
            .expect("boundary frame should not be EOF");
        assert_eq!(message.jsonrpc, JSON_RPC);
    }

    #[test]
    fn frame_reader_rejects_one_byte_over_the_shared_transport_ceiling() {
        let framed = format!("Content-Length: {}\r\n\r\n", protocol::MAX_FRAME_BYTES + 1);
        let error = read_frame(&mut BufReader::new(Cursor::new(framed)))
            .expect_err("oversized frame must be rejected before payload allocation");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(error.to_string(), "session frame too large");
    }

    #[test]
    fn frame_writer_accepts_the_shared_transport_ceiling() {
        let mut message = request(1, method::SHUTDOWN, json!({"padding": ""}));
        let empty_size = serde_json::to_vec(&message).unwrap().len();
        if let Some(Value::Object(params)) = message.params.as_mut() {
            params.insert(
                "padding".into(),
                Value::String("x".repeat(protocol::MAX_FRAME_BYTES - empty_size)),
            );
        }
        let payload = serde_json::to_vec(&message).unwrap();
        assert_eq!(payload.len(), protocol::MAX_FRAME_BYTES);

        let mut output = Vec::new();
        write_frame(&mut output, &message).expect("boundary frame should be writable");
        let header = format!("Content-Length: {}\r\n\r\n", payload.len());
        assert_eq!(output.len(), header.len() + protocol::MAX_FRAME_BYTES);
    }

    #[test]
    fn frame_writer_rejects_one_byte_over_the_shared_transport_ceiling() {
        let mut message = request(1, method::SHUTDOWN, json!({"padding": ""}));
        let empty_size = serde_json::to_vec(&message).unwrap().len();
        if let Some(Value::Object(params)) = message.params.as_mut() {
            params.insert(
                "padding".into(),
                Value::String("x".repeat(protocol::MAX_FRAME_BYTES + 1 - empty_size)),
            );
        }
        let error = write_frame(&mut Vec::new(), &message)
            .expect_err("oversized frame must be rejected before emitting headers");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(error.to_string(), "session frame too large");
    }

    #[test]
    fn rejects_requests_before_initialize_and_incompatible_versions() {
        let messages = [
            request(1, method::NODE, json!({"session_id":"s", "id":"x"})),
            request(
                2,
                method::INITIALIZE,
                json!({"protocol_name":protocol::PROTOCOL_NAME,"supported_versions":{"min":{"major":2,"minor":0},"max":{"major":2,"minor":0}},"client":{"name":"x","version":"1"},"capabilities":{}}),
            ),
        ];
        let mut output = Vec::new();
        let mut server = Server::new(&mut output, PathBuf::from("."));
        for message in messages {
            server.handle(message).unwrap();
        }
        let mut reader = BufReader::new(Cursor::new(output));
        assert_eq!(
            read_frame(&mut reader)
                .unwrap()
                .unwrap()
                .error
                .unwrap()
                .code,
            error_code::NOT_INITIALIZED
        );
        assert_eq!(
            read_frame(&mut reader)
                .unwrap()
                .unwrap()
                .error
                .unwrap()
                .code,
            error_code::INCOMPATIBLE_PROTOCOL
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)] // One session proves refresh events and every protected role.
    fn repository_stays_resident_refreshes_and_cancellation_is_structured() {
        let root = tempfile::tempdir().unwrap();
        assert!(
            std::process::Command::new("git")
                .args(["init", "--quiet"])
                .current_dir(root.path())
                .status()
                .unwrap()
                .success()
        );
        std::fs::create_dir_all(root.path().join(".elements")).unwrap();
        std::fs::create_dir_all(root.path().join("src/nested")).unwrap();
        std::fs::write(root.path().join("src/lib.rs"), "pub fn resident() {}\n").unwrap();
        let registry = root.path().join(scaffold::DEFAULT_REGISTRY);
        let initial =
            scaffold::generate_with_registry(root.path(), &ScaffoldOptions::default(), &registry)
                .unwrap();
        scaffold::write_artifact(&initial, &root.path().join(elements_app::DEFAULT_SCAFFOLD))
            .unwrap();
        let registry_before = std::fs::read(&registry).unwrap();
        let authored = root.path().join(".elements/elements.v6.jsonl");
        let history = root.path().join(DEFAULT_CHANGE_LEDGER);
        std::fs::write(&authored, b"authored sentinel\n").unwrap();
        std::fs::write(&history, b"history sentinel\n").unwrap();
        let messages = [
            request(
                1,
                method::INITIALIZE,
                json!({"protocol_name": protocol::PROTOCOL_NAME, "supported_versions": protocol::SUPPORTED_VERSIONS, "client":{"name":"test","version":"1"}, "capabilities":{"progress_events":true,"invalidation_events":true}}),
            ),
            request(2, method::OPEN, json!({"input": ""})),
            Message {
                jsonrpc: JSON_RPC.into(),
                id: None,
                method: Some(method::CANCEL.into()),
                params: Some(json!({"id":3})),
                result: None,
                error: None,
            },
            request(
                3,
                method::NODE,
                json!({"session_id":"session-1", "revision":1, "id":"missing"}),
            ),
            request(4, method::REFRESH, json!({"session_id":"session-1"})),
            request(5, method::SHUTDOWN, json!({})),
            Message {
                jsonrpc: JSON_RPC.into(),
                id: None,
                method: Some(method::EXIT.into()),
                params: None,
                result: None,
                error: None,
            },
        ];
        let mut output = Vec::new();
        Server::new(&mut output, root.path().join("src/nested"))
            .run(&mut BufReader::new(Cursor::new(input(&messages))))
            .unwrap();
        let mut reader = BufReader::new(Cursor::new(output));
        let mut replies = Vec::new();
        while let Some(message) = read_frame(&mut reader).unwrap() {
            replies.push(message);
        }
        let refresh_reply = replies
            .iter()
            .find(|m| m.id == Some(RequestId::Number(4)))
            .unwrap();
        let progress = replies
            .iter()
            .filter(|message| message.method.as_deref() == Some(event::PROGRESS))
            .map(|message| message.params.as_ref().unwrap())
            .collect::<Vec<_>>();
        let open_started = progress
            .iter()
            .find(|value| value["token"] == "open" && value["current"] == 0)
            .unwrap();
        assert_eq!(open_started["request_id"], 2);
        assert_eq!(open_started["operation"], method::OPEN);
        for value in progress.iter().filter(|value| value["token"] == "refresh") {
            assert_eq!(value["request_id"], 4);
            assert_eq!(value["operation"], method::REFRESH);
            assert_eq!(value["session_id"], "session-1");
            assert!(value["revision"] == 1 || value["revision"] == 2);
        }
        assert!(
            refresh_reply.error.is_none(),
            "conventional refresh failed: {:?}",
            refresh_reply.error
        );
        assert_eq!(
            replies
                .iter()
                .filter(|m| m.method.as_deref() == Some(event::MODEL_CHANGED))
                .count(),
            2
        );
        assert_eq!(
            replies
                .iter()
                .filter(|m| m.method.as_deref() == Some(event::REFRESH_COMPLETE))
                .count(),
            1
        );
        let cancelled = replies
            .iter()
            .find(|m| m.id == Some(RequestId::Number(3)))
            .unwrap();
        assert_eq!(
            cancelled.error.as_ref().unwrap().code,
            error_code::REQUEST_CANCELLED
        );
        let refresh = replies
            .iter()
            .find(|m| m.id == Some(RequestId::Number(4)))
            .unwrap();
        assert_eq!(refresh.result.as_ref().unwrap()["revision"], 2);
        let refresh_value = refresh.result.as_ref().unwrap();
        assert!(refresh_value["report"]["current"].is_boolean());
        assert!(refresh_value["report"]["applicable"].is_boolean());
        assert!(
            !refresh_value["report"]["artifacts"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        let freshness_event = replies
            .iter()
            .find(|m| m.method.as_deref() == Some(event::FRESHNESS_CHANGED))
            .unwrap();
        assert_eq!(
            freshness_event.params.as_ref().unwrap()["report"],
            refresh_value["report"]
        );
        assert_eq!(std::fs::read(&registry).unwrap(), registry_before);
        assert_eq!(std::fs::read(&authored).unwrap(), b"authored sentinel\n");
        assert_eq!(std::fs::read(&history).unwrap(), b"history sentinel\n");
        let storage = replies
            .iter()
            .find(|m| m.method.as_deref() == Some(event::DIAGNOSTICS))
            .unwrap();
        let codes = storage.params.as_ref().unwrap()["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["code"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            codes,
            [
                "storage_role.authored_retained_architecture",
                "storage_role.working_operational_intent",
                "storage_role.persistent_structural_identity",
                "storage_role.regenerable_observed_facts",
                "storage_role.append_only_history",
                "structural_cache.cold",
            ]
        );
    }

    #[test]
    fn missing_repository_scaffold_is_reported_and_explicit_refresh_preserves_roles() {
        let root = tempfile::tempdir().unwrap();
        assert!(
            std::process::Command::new("git")
                .args(["init", "--quiet"])
                .current_dir(root.path())
                .status()
                .unwrap()
                .success()
        );
        std::fs::create_dir_all(root.path().join("src/nested")).unwrap();
        std::fs::create_dir_all(root.path().join(".elements")).unwrap();
        std::fs::write(root.path().join("src/lib.rs"), "pub fn discovered() {}\n").unwrap();
        let authored = root.path().join(".elements/elements.v6.jsonl");
        let history = root.path().join(DEFAULT_CHANGE_LEDGER);
        std::fs::write(&authored, b"authored sentinel\n").unwrap();
        std::fs::write(&history, b"history sentinel\n").unwrap();

        let mut output = Vec::new();
        let mut server = Server::new(&mut output, root.path().join("src/nested"));
        server
            .handle(request(
                1,
                method::INITIALIZE,
                json!({
                    "protocol_name": protocol::PROTOCOL_NAME,
                    "supported_versions": protocol::SUPPORTED_VERSIONS,
                    "client": {"name": "missing-scaffold", "version": "1"},
                    "capabilities": {"invalidation_events": true}
                }),
            ))
            .unwrap();
        server
            .handle(request(2, method::OPEN, json!({"input": ""})))
            .unwrap();
        assert_eq!(server.revision, 1);
        assert!(!root.path().join(elements_app::DEFAULT_SCAFFOLD).exists());
        server
            .handle(request(
                3,
                canonical_method::STRUCTURAL_SCAFFOLD_REFRESH,
                json!({"session_id": "session-1"}),
            ))
            .unwrap();
        let registry = root.path().join(scaffold::DEFAULT_REGISTRY);
        let registry_after_first = std::fs::read(&registry).unwrap();
        server
            .handle(request(
                4,
                canonical_method::STRUCTURAL_SCAFFOLD_REFRESH,
                json!({"session_id": "session-1"}),
            ))
            .unwrap();
        assert_eq!(std::fs::read(&registry).unwrap(), registry_after_first);
        assert_eq!(std::fs::read(&authored).unwrap(), b"authored sentinel\n");
        assert_eq!(std::fs::read(&history).unwrap(), b"history sentinel\n");
        drop(server);

        let mut reader = BufReader::new(Cursor::new(output));
        let mut messages = Vec::new();
        while let Some(message) = read_frame(&mut reader).unwrap() {
            messages.push(message);
        }
        let freshness = messages
            .iter()
            .filter(|message| message.method.as_deref() == Some(event::FRESHNESS_CHANGED))
            .collect::<Vec<_>>();
        assert_eq!(
            freshness[0].params.as_ref().unwrap()["freshness"],
            "missing"
        );
        let scaffold = &freshness[0].params.as_ref().unwrap()["report"]["artifacts"][0];
        assert_eq!(scaffold["freshness"], "missing");
        assert_eq!(scaffold["refresh_actions"][0]["code"], "scaffold");
        for id in [3, 4] {
            let refreshed = messages
                .iter()
                .find(|message| message.id == Some(RequestId::Number(id)))
                .unwrap()
                .result
                .as_ref()
                .unwrap();
            assert_eq!(refreshed["fresh"], true);
            assert_eq!(refreshed["freshness"], "current");
        }
    }

    #[test]
    fn later_cancel_interrupts_queued_search_before_orderly_shutdown() {
        let dataset =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/ccsm/selfhost-slice.jsonl");
        let messages = [
            request(
                1,
                method::INITIALIZE,
                json!({"protocol_name": protocol::PROTOCOL_NAME, "supported_versions": protocol::SUPPORTED_VERSIONS, "client":{"name":"test","version":"1"}, "capabilities":{}}),
            ),
            request(2, method::OPEN, json!({"input":dataset})),
            request(
                3,
                method::SEARCH,
                json!({"session_id":"session-1","revision":1,"query":""}),
            ),
            Message {
                jsonrpc: JSON_RPC.into(),
                id: None,
                method: Some(method::CANCEL.into()),
                params: Some(json!({"id":3})),
                result: None,
                error: None,
            },
            request(4, method::SHUTDOWN, json!({})),
            Message {
                jsonrpc: JSON_RPC.into(),
                id: None,
                method: Some(method::EXIT.into()),
                params: None,
                result: None,
                error: None,
            },
        ];
        let mut output = Vec::new();
        Server::new(&mut output, PathBuf::from("."))
            .run(&mut BufReader::new(Cursor::new(input(&messages))))
            .unwrap();
        let mut reader = BufReader::new(Cursor::new(output));
        let mut replies = Vec::new();
        while let Some(message) = read_frame(&mut reader).unwrap() {
            replies.push(message);
        }
        let cancelled = replies
            .iter()
            .position(|m| m.id == Some(RequestId::Number(3)))
            .unwrap();
        let shutdown = replies
            .iter()
            .position(|m| m.id == Some(RequestId::Number(4)))
            .unwrap();
        assert_eq!(
            replies[cancelled].error.as_ref().unwrap().code,
            error_code::REQUEST_CANCELLED
        );
        assert!(cancelled < shutdown);
        assert!(replies[shutdown].error.is_none());
    }

    #[test]
    fn legacy_client_receives_nested_root_hierarchy() {
        let dataset =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/ccsm/minimal.jsonl");
        let messages = [
            request(
                1,
                method::INITIALIZE,
                json!({"protocol_name": protocol::PROTOCOL_NAME, "supported_versions": protocol::SUPPORTED_VERSIONS, "client":{"name":"legacy","version":"1"}, "capabilities":{}}),
            ),
            request(2, method::OPEN, json!({"input":dataset})),
            request(
                3,
                method::HIERARCHY,
                json!({"session_id":"session-1","revision":1,"page_size":1}),
            ),
        ];
        let mut output = Vec::new();
        Server::new(&mut output, PathBuf::from("."))
            .run(&mut BufReader::new(Cursor::new(input(&messages))))
            .unwrap();
        let mut reader = BufReader::new(Cursor::new(output));
        let mut replies = Vec::new();
        while let Some(message) = read_frame(&mut reader).unwrap() {
            replies.push(message);
        }
        let initialized = replies
            .iter()
            .find(|message| message.id == Some(RequestId::Number(1)))
            .unwrap()
            .result
            .as_ref()
            .unwrap();
        assert_eq!(initialized["capabilities"]["progressive_hierarchy"], true);
        let hierarchy = replies
            .iter()
            .find(|message| message.id == Some(RequestId::Number(3)))
            .unwrap()
            .result
            .as_ref()
            .unwrap();
        assert_eq!(hierarchy["next_page_token"], "hierarchy-v1:1");
        assert_eq!(hierarchy["items"][0]["children"][0]["kind"], "file");
    }

    #[test]
    fn cancellation_registry_is_bounded_under_unknown_flood() {
        let mut messages = Vec::new();
        for id in 0..(CANCELLATION_REGISTRY_CAPACITY * 4) {
            messages.push(Message {
                jsonrpc: JSON_RPC.into(),
                id: None,
                method: Some(method::CANCEL.into()),
                params: Some(json!({"id":id})),
                result: None,
                error: None,
            });
        }
        let mut output = Vec::new();
        let mut server = Server::new(&mut output, PathBuf::from("."));
        server
            .run(&mut BufReader::new(Cursor::new(input(&messages))))
            .unwrap();
        assert_eq!(
            server.cancelled.lock().unwrap().len(),
            CANCELLATION_REGISTRY_CAPACITY
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn hierarchy_pages_preserve_revision_truncation_and_child_shape() {
        let dataset =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/ccsm/minimal.jsonl");
        let messages = [
            request(
                1,
                method::INITIALIZE,
                json!({"protocol_name": protocol::PROTOCOL_NAME, "supported_versions": protocol::SUPPORTED_VERSIONS, "client":{"name":"test","version":"1"}, "capabilities":{"progressive_hierarchy":true}}),
            ),
            request(2, method::OPEN, json!({"input":dataset})),
            request(
                3,
                method::HIERARCHY,
                json!({"session_id":"session-1","revision":1,"page_size":1}),
            ),
            request(
                4,
                method::HIERARCHY,
                json!({"session_id":"session-1","revision":1,"page_size":1,"page_token":"hierarchy-v2:1:-:1"}),
            ),
            request(
                5,
                method::GRAPH,
                json!({"session_id":"session-1","revision":1,"page_size":1,"depth":1}),
            ),
            request(
                6,
                method::GRAPH,
                json!({"session_id":"session-1","revision":1,"page_size":1,"page_token":"graph-v1:1","depth":1}),
            ),
            request(
                7,
                method::GRAPH,
                json!({"session_id":"session-1","revision":1,"page_size":1,"page_token":"graph-v1:999","depth":1}),
            ),
            request(
                8,
                method::HIERARCHY,
                json!({"session_id":"session-1","revision":1,"parent_id":"pkg:pkg/loader"}),
            ),
        ];
        let mut output = Vec::new();
        Server::new(&mut output, PathBuf::from("."))
            .run(&mut BufReader::new(Cursor::new(input(&messages))))
            .unwrap();
        let mut reader = BufReader::new(Cursor::new(output));
        let mut replies = Vec::new();
        while let Some(message) = read_frame(&mut reader).unwrap() {
            replies.push(message);
        }
        let first = replies
            .iter()
            .find(|m| m.id == Some(RequestId::Number(3)))
            .unwrap()
            .result
            .as_ref()
            .unwrap();
        assert_eq!(first["revision"], 1);
        assert_eq!(first["truncated"], true);
        assert_eq!(first["next_page_token"], "hierarchy-v2:1:-:1");
        assert_eq!(first["items"].as_array().unwrap().len(), 1);
        assert!(first["items"][0].get("total_children").is_some());
        assert!(first["items"][0].get("children").is_some());
        let second = replies
            .iter()
            .find(|m| m.id == Some(RequestId::Number(4)))
            .unwrap()
            .result
            .as_ref()
            .unwrap();
        assert_eq!(second["revision"], 1);
        assert_ne!(second["items"], first["items"]);
        let children = replies
            .iter()
            .find(|m| m.id == Some(RequestId::Number(8)))
            .unwrap()
            .result
            .as_ref()
            .unwrap();
        assert_eq!(children["items"].as_array().unwrap().len(), 1);
        assert_eq!(children["items"][0]["kind"], "file");
        assert_eq!(children["items"][0]["children"], json!([]));
        let graph_first = replies
            .iter()
            .find(|m| m.id == Some(RequestId::Number(5)))
            .unwrap()
            .result
            .as_ref()
            .unwrap();
        let graph_second = replies
            .iter()
            .find(|m| m.id == Some(RequestId::Number(6)))
            .unwrap()
            .error
            .as_ref()
            .unwrap();
        assert_eq!(graph_first["data"]["nodes"].as_array().unwrap().len(), 1);
        assert_eq!(graph_first["truncated"], true);
        assert!(
            graph_first["next_page_token"]
                .as_str()
                .unwrap()
                .starts_with("elements-session-page-v2.")
        );
        assert_eq!(graph_second.data.as_ref().unwrap().kind, "invalid_input");
        let invalid_graph = replies
            .iter()
            .find(|m| m.id == Some(RequestId::Number(7)))
            .unwrap()
            .error
            .as_ref()
            .unwrap();
        assert_eq!(invalid_graph.data.as_ref().unwrap().kind, "invalid_input");
    }

    #[test]
    fn search_pages_are_bounded_and_bad_tokens_keep_machine_error_details() {
        let dataset =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/ccsm/selfhost-slice.jsonl");
        let messages = [
            request(
                1,
                method::INITIALIZE,
                json!({"protocol_name": protocol::PROTOCOL_NAME, "supported_versions": protocol::SUPPORTED_VERSIONS, "client":{"name":"test","version":"1"}, "capabilities":{"progress_events":true}}),
            ),
            request(2, method::OPEN, json!({"input":dataset})),
            request(
                3,
                method::SEARCH,
                json!({"session_id":"session-1","revision":1,"query":"","page_size":1}),
            ),
            request(
                4,
                method::SEARCH,
                json!({"session_id":"session-1","revision":1,"query":"","page_size":1,"page_token":"search-v1:1"}),
            ),
            request(
                5,
                method::SEARCH,
                json!({"session_id":"session-1","revision":1,"query":"","page_token":"not-a-token"}),
            ),
            request(
                6,
                method::SEARCH,
                json!({"session_id":"session-1","revision":1,"query":"","page_size":1,"page_token":"search-v1:999999"}),
            ),
        ];
        let mut output = Vec::new();
        Server::new(&mut output, PathBuf::from("."))
            .run(&mut BufReader::new(Cursor::new(input(&messages))))
            .unwrap();
        let mut reader = BufReader::new(Cursor::new(output));
        let mut replies = Vec::new();
        while let Some(message) = read_frame(&mut reader).unwrap() {
            replies.push(message);
        }
        let initialize = replies
            .iter()
            .find(|m| m.id == Some(RequestId::Number(1)))
            .unwrap();
        assert_eq!(
            initialize.result.as_ref().unwrap()["capabilities"]["cancellation"],
            true
        );
        let first = replies
            .iter()
            .find(|m| m.id == Some(RequestId::Number(3)))
            .unwrap()
            .result
            .as_ref()
            .unwrap();
        assert_eq!(first["data"]["results"].as_array().unwrap().len(), 1);
        assert_eq!(first["truncated"], true);
        assert_eq!(first["next_page_token"], "search-v1:1");
        let second = replies
            .iter()
            .find(|m| m.id == Some(RequestId::Number(4)))
            .unwrap()
            .result
            .as_ref()
            .unwrap();
        assert_ne!(first["data"]["results"], second["data"]["results"]);
        let invalid = replies
            .iter()
            .find(|m| m.id == Some(RequestId::Number(5)))
            .unwrap()
            .error
            .as_ref()
            .unwrap();
        assert_eq!(invalid.data.as_ref().unwrap().kind, "invalid_input");
        assert_eq!(invalid.code, 10_001);
        assert_eq!(
            invalid.data.as_ref().unwrap().details.as_ref().unwrap()["page_token"],
            "not-a-token"
        );
        let beyond = replies
            .iter()
            .find(|m| m.id == Some(RequestId::Number(6)))
            .unwrap()
            .error
            .as_ref()
            .unwrap();
        assert_eq!(beyond.data.as_ref().unwrap().kind, "invalid_input");
        assert_eq!(
            beyond.data.as_ref().unwrap().details.as_ref().unwrap()["page_token"],
            "search-v1:999999"
        );
        assert!(
            replies
                .iter()
                .any(|m| m.method.as_deref() == Some(event::PROGRESS)
                    && m.params.as_ref().is_some_and(|p| p["token"] == "search"))
        );
    }

    #[test]
    fn lifecycle_and_session_validation_return_specific_errors() {
        let dataset =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/ccsm/minimal.jsonl");
        let init = json!({"protocol_name":protocol::PROTOCOL_NAME,"supported_versions":protocol::SUPPORTED_VERSIONS,"client":{"name":"x","version":"1"},"capabilities":{}});
        let messages = [
            request(1, method::INITIALIZE, init.clone()),
            request(2, method::INITIALIZE, init),
            request(3, method::OPEN, json!({"input":dataset})),
            request(
                4,
                method::NODE,
                json!({"session_id":"wrong","revision":1,"id":"x"}),
            ),
            request(
                5,
                method::NODE,
                json!({"session_id":"session-1","revision":99,"id":"x"}),
            ),
            request(6, method::REFRESH, json!({"session_id":"wrong"})),
            Message {
                jsonrpc: JSON_RPC.into(),
                id: None,
                method: Some(method::EXIT.into()),
                params: None,
                result: None,
                error: None,
            },
        ];
        let mut output = Vec::new();
        Server::new(&mut output, PathBuf::from("."))
            .run(&mut BufReader::new(Cursor::new(input(&messages))))
            .unwrap();
        let mut reader = BufReader::new(Cursor::new(output));
        let mut replies = Vec::new();
        while let Some(m) = read_frame(&mut reader).unwrap() {
            replies.push(m);
        }
        let error = |id| {
            replies
                .iter()
                .find(|m| m.id == Some(RequestId::Number(id)))
                .unwrap()
                .error
                .as_ref()
                .unwrap()
        };
        assert_eq!(error(2).data.as_ref().unwrap().kind, "already_initialized");
        assert_eq!(error(4).data.as_ref().unwrap().kind, "invalid_session");
        assert_eq!(error(5).code, error_code::REVISION_CONFLICT);
        assert_eq!(error(6).data.as_ref().unwrap().kind, "invalid_session");
        assert!(
            replies
                .iter()
                .any(|m| m.method.as_deref() == Some(event::DIAGNOSTICS))
        );
    }

    #[test]
    fn interaction_services_are_typed_revisioned_and_honestly_capable() {
        let dataset =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/ccsm/selfhost-slice.jsonl");
        let oversized_kinds = (0..201)
            .map(|index| format!("kind-{index}"))
            .collect::<Vec<_>>();
        let messages = vec![
            request(
                1,
                method::INITIALIZE,
                json!({"protocol_name":protocol::PROTOCOL_NAME,"supported_versions":protocol::SUPPORTED_VERSIONS,"client":{"name":"x","version":"1"},"capabilities":{"invalidation_events":true}}),
            ),
            request(2, method::OPEN, json!({"input":dataset})),
            request(
                3,
                method::FILTERS,
                json!({"session_id":"session-1","revision":1}),
            ),
            request(
                4,
                method::SEARCH,
                json!({"session_id":"session-1","revision":1,"query":"src","page_size":1,"language":"not-a-language"}),
            ),
            request(
                5,
                method::IMPACT,
                json!({"session_id":"session-1","revision":1,"mode":"worktree","max_depth":1}),
            ),
            request(
                7,
                method::RECONCILE,
                json!({"session_id":"session-1","revision":1}),
            ),
            request(8, method::REFRESH, json!({"session_id":"session-1"})),
            request(
                9,
                method::LAYERS,
                json!({"session_id":"session-1","revision":1,"kinds":oversized_kinds}),
            ),
        ];
        let mut output = Vec::new();
        Server::new(&mut output, PathBuf::from("."))
            .run(&mut BufReader::new(Cursor::new(input(&messages))))
            .unwrap();
        let mut reader = BufReader::new(Cursor::new(output));
        let mut replies = Vec::new();
        while let Some(m) = read_frame(&mut reader).unwrap() {
            replies.push(m);
        }
        let result = |id| {
            replies
                .iter()
                .find(|m| m.id == Some(RequestId::Number(id)))
                .unwrap()
                .result
                .as_ref()
                .unwrap()
        };
        assert_eq!(result(3)["revision"], 1);
        assert!(
            result(3)["data"]["kinds"]
                .as_array()
                .is_some_and(|v| !v.is_empty())
        );
        assert_eq!(result(4)["revision"], 1);
        assert_eq!(result(4)["data"]["query"], "src");
        assert_eq!(result(4)["data"]["results"].as_array().unwrap().len(), 0);
        assert_eq!(result(5)["revision"], 1);
        assert_eq!(result(5)["data"]["range"]["mode"], "worktree");
        assert_eq!(result(7)["revision"], 1);
        assert!(result(7)["items"].as_array().is_some());
        assert!(result(7)["findings"].as_array().is_some());
        assert_eq!(result(9)["data"]["kinds"].as_array().unwrap().len(), 200);
        assert_eq!(result(9)["data"]["truncated"], true);
        let refresh_error = replies
            .iter()
            .find(|m| m.id == Some(RequestId::Number(8)))
            .unwrap()
            .error
            .as_ref()
            .unwrap();
        assert_eq!(refresh_error.data.as_ref().unwrap().kind, "unsupported");
        assert_eq!(
            replies
                .iter()
                .filter(|m| m.method.as_deref() == Some(event::FRESHNESS_CHANGED))
                .count(),
            1
        );
        assert!(
            !replies
                .iter()
                .any(|m| m.method.as_deref() == Some(event::REFRESH_COMPLETE))
        );
        let init = result(1);
        assert_eq!(init["capabilities"]["reconciliation"], true);
    }

    #[test]
    #[allow(clippy::too_many_lines)] // One legacy session proves every 1.1-gated surface.
    fn protocol_10_is_rejected_without_opening_legacy_routes() {
        let root = tempfile::tempdir().unwrap();
        let dataset = root.path().join("scaffold.jsonl");
        std::fs::copy(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/ccsm/minimal.jsonl"),
            &dataset,
        )
        .unwrap();
        std::fs::write(
            root.path().join("elements.intent.jsonl"),
            "{\"schema_version\":\"1.1\",\"record_type\":\"planned_element\",\"id\":\"plan:legacy\",\"provenance\":\"declared\",\"name\":\"Legacy\",\"specificity\":\"file\",\"lifecycle\":\"accepted\",\"realization\":\"expected\",\"mappings\":[{\"id\":\"primary\",\"element_ids\":[\"file:pkg/loader/ccsm.go\"]}]}\n",
        )
        .unwrap();
        let version_10 = json!({
            "min": {"major": 1, "minor": 0},
            "max": {"major": 1, "minor": 0},
        });
        let messages = [
            request(
                1,
                method::INITIALIZE,
                json!({"protocol_name":protocol::PROTOCOL_NAME,"supported_versions":version_10,"client":{"name":"legacy-viewer","version":"1"},"capabilities":{}}),
            ),
            request(2, method::OPEN, json!({"input":dataset})),
            request(
                3,
                method::PLAN_HIERARCHY,
                json!({"session_id":"session-1","revision":1}),
            ),
            request(
                4,
                method::PLAN_NODE,
                json!({"session_id":"session-1","revision":1,"id":"plan:legacy"}),
            ),
            request(
                5,
                method::ELEMENT_CHANGE,
                json!({"session_id":"session-1","revision":1,"id":"change:legacy"}),
            ),
            request(
                6,
                method::PLAN_MIGRATION_AUDIT,
                json!({"session_id":"session-1","revision":1}),
            ),
            request(
                7,
                canonical_method::ARCHITECTURE_ASSERTION_LIST,
                json!({"session_id":"session-1","revision":1}),
            ),
        ];
        let mut output = Vec::new();
        Server::new(&mut output, root.path().to_path_buf())
            .run(&mut BufReader::new(Cursor::new(input(&messages))))
            .unwrap();
        let mut reader = BufReader::new(Cursor::new(output));
        let mut replies = Vec::new();
        while let Some(message) = read_frame(&mut reader).unwrap() {
            replies.push(message);
        }
        let reply = |id| {
            replies
                .iter()
                .find(|message| message.id == Some(RequestId::Number(id)))
                .unwrap()
        };

        let rejection = reply(1).error.as_ref().unwrap();
        assert_eq!(rejection.code, error_code::INCOMPATIBLE_PROTOCOL);
        assert_eq!(
            rejection.data.as_ref().unwrap().kind,
            "incompatible_protocol"
        );
        for id in 2..=7 {
            assert_eq!(
                reply(id).error.as_ref().unwrap().code,
                error_code::NOT_INITIALIZED
            );
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)] // one framed session proves pagination and plan filtering together
    fn planned_views_remain_revisioned_bounded_legacy_recovery_routes() {
        let root = tempfile::tempdir().unwrap();
        let dataset = root.path().join("scaffold.jsonl");
        std::fs::copy(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/ccsm/minimal.jsonl"),
            &dataset,
        )
        .unwrap();
        std::fs::write(
            root.path().join("elements.intent.jsonl"),
            concat!(
                "{\"schema_version\":\"1.1\",\"record_type\":\"planned_element\",\"id\":\"plan:a\",\"provenance\":\"declared\",\"name\":\"A\",\"specificity\":\"conceptual\",\"lifecycle\":\"accepted\",\"realization\":\"composed\"}\n",
                "{\"schema_version\":\"1.1\",\"record_type\":\"planned_element\",\"id\":\"plan:b\",\"provenance\":\"declared\",\"name\":\"B\",\"specificity\":\"capability\",\"lifecycle\":\"accepted\"}\n",
                "{\"schema_version\":\"1.1\",\"record_type\":\"planned_element\",\"id\":\"plan:a/file\",\"provenance\":\"declared\",\"name\":\"A file\",\"specificity\":\"file\",\"lifecycle\":\"accepted\",\"realization\":\"expected\",\"parent_id\":\"plan:a\",\"mappings\":[{\"id\":\"file\",\"element_ids\":[\"file:pkg/loader/ccsm.go\"]}]}\n",
                "{\"schema_version\":\"1.1\",\"record_type\":\"planned_element\",\"id\":\"plan:future\",\"provenance\":\"declared\",\"name\":\"Future\",\"specificity\":\"file\",\"lifecycle\":\"accepted\",\"realization\":\"expected\",\"mappings\":[{\"id\":\"future\",\"element_ids\":[\"missing\"]}]}\n",
                "{\"schema_version\":\"1.1\",\"record_type\":\"planned_element\",\"id\":\"plan:package\",\"provenance\":\"declared\",\"name\":\"Loader package\",\"specificity\":\"package\",\"lifecycle\":\"proposed\",\"realization\":\"expected\",\"mappings\":[{\"id\":\"loader-package\",\"selector\":{\"kinds\":[\"package\"],\"path_globs\":[\"pkg/loader\"]},\"cardinality\":\"one\"}]}\n"
            ),
        )
        .unwrap();
        let messages = [
            request(
                1,
                method::INITIALIZE,
                json!({"protocol_name":protocol::PROTOCOL_NAME,"supported_versions":protocol::SUPPORTED_VERSIONS,"client":{"name":"x","version":"1"},"capabilities":{}}),
            ),
            request(2, method::OPEN, json!({"input":dataset})),
            request(
                3,
                method::PLAN_HIERARCHY,
                json!({"session_id":"session-1","revision":1,"page_size":1}),
            ),
            request(
                4,
                method::PLAN_HIERARCHY,
                json!({"session_id":"session-1","revision":1,"page_size":10,"parent_id":"plan:a"}),
            ),
            request(
                5,
                method::PLAN_NODE,
                json!({"session_id":"session-1","revision":1,"id":"plan:a/file","page_size":1}),
            ),
            request(
                6,
                method::PLAN_NODE,
                json!({"session_id":"session-1","revision":99,"id":"plan:a"}),
            ),
            request(
                7,
                method::RECONCILE,
                json!({"session_id":"session-1","revision":1}),
            ),
            request(
                8,
                method::PLAN_HIERARCHY,
                json!({"session_id":"session-1","revision":1,"page_size":10,"actionable_only":true}),
            ),
            request(
                9,
                method::PLAN_NODE,
                json!({"session_id":"session-1","revision":1,"id":"plan:package"}),
            ),
            request(
                10,
                method::PLAN_NODE,
                json!({"session_id":"session-1","revision":1,"id":"plan:a"}),
            ),
        ];
        let mut output = Vec::new();
        Server::new(&mut output, root.path().to_path_buf())
            .run(&mut BufReader::new(Cursor::new(input(&messages))))
            .unwrap();
        let mut reader = BufReader::new(Cursor::new(output));
        let mut replies = Vec::new();
        while let Some(message) = read_frame(&mut reader).unwrap() {
            replies.push(message);
        }
        let reply = |id| {
            replies
                .iter()
                .find(|message| message.id == Some(RequestId::Number(id)))
                .unwrap()
        };
        let initialized_capabilities = &reply(1).result.as_ref().unwrap()["capabilities"];
        assert_eq!(initialized_capabilities["element_change_history"], true);
        for capability in [
            "planned_architecture",
            "planned_architecture_v5",
            "plan_migration_audit",
        ] {
            assert!(
                initialized_capabilities.get(capability).is_none(),
                "retired capability advertised at 1.1: {capability}"
            );
        }
        let roots = reply(3).result.as_ref().unwrap();
        assert_eq!(roots["items"].as_array().unwrap().len(), 1);
        assert!(roots["items"][0].get("plan_kind").is_some());
        assert_eq!(roots["items"][0]["realization"], "composed");
        assert_eq!(roots["items"][0]["conformance"], "conforming");
        assert_eq!(roots["truncated"], true);
        assert_eq!(roots["next_page_token"], "plan-hierarchy-v1:1");
        let children = reply(4).result.as_ref().unwrap();
        assert_eq!(children["items"][0]["id"], "plan:a/file");
        let node = reply(5).result.as_ref().unwrap();
        assert_eq!(node["data"]["id"], "plan:a/file");
        assert!(node["data"]["mappings"].is_array());
        assert_eq!(
            reply(6).error.as_ref().unwrap().code,
            error_code::REVISION_CONFLICT
        );
        let reconciliation = reply(7).result.as_ref().unwrap();
        assert!(
            reconciliation["findings"]
                .as_array()
                .unwrap()
                .iter()
                .all(|finding| {
                    finding.get("reason").is_some()
                        && finding.get("planned_ids").is_some()
                        && finding.get("observed_ids").is_some()
                })
        );
        let actionable = reply(8).result.as_ref().unwrap();
        assert_eq!(actionable["items"].as_array().unwrap().len(), 1);
        assert_eq!(actionable["items"][0]["id"], "plan:future");
        assert_eq!(actionable["items"][0]["conformance"], "gap");
        assert_eq!(actionable["items"][0]["actionable"], true);
        let proposed_package = reply(9).result.as_ref().unwrap();
        assert_eq!(proposed_package["data"]["mappings"][0]["status"], "matched");
        assert_eq!(proposed_package["data"]["lifecycle"], "proposed");
        assert_eq!(
            proposed_package["data"]["mappings"][0]["observed_ids"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        let composed_parent = reply(10).result.as_ref().unwrap();
        assert_eq!(composed_parent["data"]["realization"], "composed");
        assert_eq!(composed_parent["data"]["conformance"], "conforming");
        assert!(
            composed_parent["data"]["mappings"]
                .as_array()
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn v5_planned_session_projection_exposes_current_revision_and_primary_overlap() {
        let root = tempfile::tempdir().unwrap();
        let dataset = root.path().join("scaffold.jsonl");
        std::fs::copy(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/ccsm/minimal.jsonl"),
            &dataset,
        )
        .unwrap();
        std::fs::write(
            root.path().join("elements.intent.jsonl"),
            concat!(
                "{\"schema_version\":\"elements.intent/3.0\",\"record_type\":\"planned_element\",\"id\":\"plan-revision:api:1\",\"planned_element_id\":\"plan:api\",\"revision\":1,\"content_witness\":\"sha256:0000000000000000000000000000000000000000000000000000000000000000\",\"recorded_at\":\"2026-07-23T00:00:00Z\",\"provenance\":\"declared\",\"project_id\":\"project:test\",\"name\":\"Old API\",\"specificity\":\"file\",\"lifecycle\":\"proposed\",\"plan_kind\":\"concrete\",\"realization\":\"expected\",\"primary_realization\":{\"mechanism\":\"element_id\",\"element_id\":\"missing\"},\"realization_binding_revision_id\":\"binding:api:1\"}\n",
                "{\"schema_version\":\"elements.intent/3.0\",\"record_type\":\"planned_element\",\"id\":\"plan-revision:api:2\",\"planned_element_id\":\"plan:api\",\"revision\":2,\"content_witness\":\"sha256:1111111111111111111111111111111111111111111111111111111111111111\",\"recorded_at\":\"2026-07-23T01:00:00Z\",\"provenance\":\"declared\",\"project_id\":\"project:test\",\"name\":\"API\",\"specificity\":\"file\",\"lifecycle\":\"accepted\",\"plan_kind\":\"concrete\",\"realization\":\"expected\",\"primary_realization\":{\"mechanism\":\"element_id\",\"element_id\":\"file:pkg/loader/ccsm.go\"},\"realization_binding_revision_id\":\"binding:api:2\"}\n",
                "{\"schema_version\":\"elements.intent/3.0\",\"record_type\":\"planned_element\",\"id\":\"plan-revision:other:1\",\"planned_element_id\":\"plan:other\",\"revision\":1,\"content_witness\":\"sha256:2222222222222222222222222222222222222222222222222222222222222222\",\"recorded_at\":\"2026-07-23T00:00:00Z\",\"provenance\":\"declared\",\"project_id\":\"project:test\",\"name\":\"Other\",\"specificity\":\"file\",\"lifecycle\":\"accepted\",\"plan_kind\":\"concrete\",\"realization\":\"expected\",\"primary_realization\":{\"mechanism\":\"element_id\",\"element_id\":\"file:pkg/loader/ccsm.go\"},\"realization_binding_revision_id\":\"binding:other:1\"}\n"
            ),
        )
        .unwrap();
        let messages = [
            request(
                1,
                method::INITIALIZE,
                json!({
                    "protocol_name": protocol::PROTOCOL_NAME,
                    "supported_versions": {
                        "min": {"major": 1, "minor": 2},
                        "max": {"major": 1, "minor": 2}
                    },
                    "client": {"name":"viewer","version":"1"},
                    "capabilities": {}
                }),
            ),
            request(2, method::OPEN, json!({"input":dataset})),
            request(
                3,
                method::PLAN_NODE,
                json!({"session_id":"session-1","revision":1,"id":"plan:api"}),
            ),
        ];
        let mut output = Vec::new();
        Server::new(&mut output, root.path().to_path_buf())
            .run(&mut BufReader::new(Cursor::new(input(&messages))))
            .unwrap();
        let mut reader = BufReader::new(Cursor::new(output));
        let mut replies = Vec::new();
        while let Some(message) = read_frame(&mut reader).unwrap() {
            replies.push(message);
        }
        let reply = |id| {
            replies
                .iter()
                .find(|message| message.id == Some(RequestId::Number(id)))
                .unwrap()
                .result
                .as_ref()
                .unwrap()
        };
        let initialized = reply(1);
        assert_eq!(initialized["negotiated_version"]["minor"], 2);
        assert_eq!(initialized["capabilities"]["element_change_history"], true);
        for capability in [
            "planned_architecture",
            "planned_architecture_v5",
            "plan_migration_audit",
        ] {
            assert!(initialized["capabilities"].get(capability).is_none());
        }
        let node = &reply(3)["data"];
        assert_eq!(node["schema_version"], "elements.intent/3.0");
        assert_eq!(node["id"], "plan:api");
        assert_eq!(node["current_revision"]["id"], "plan-revision:api:2");
        assert_eq!(node["revision_count"], 2);
        assert_eq!(
            node["authoritative_inputs"]["planned_revision_id"],
            "plan-revision:api:2"
        );
        assert!(
            node["authoritative_inputs"]["scaffold_content_witness"]
                .as_str()
                .unwrap()
                .starts_with("sha256:")
        );
        assert_eq!(node["primary_realization"]["status"], "overlap");
        assert_eq!(
            node["primary_realization"]["candidate_ids"],
            json!(["file:pkg/loader/ccsm.go"])
        );
        assert_eq!(
            node["primary_realization"]["overlap_plan_ids"],
            json!(["plan:other"])
        );
        assert_eq!(node["primary_realization"]["observed_id"], Value::Null);
    }

    #[test]
    #[allow(clippy::too_many_lines)] // One framed session covers both new read-only 1.1 services.
    fn v11_change_history_and_migration_audit_are_exact_bounded_and_typed() {
        let root = tempfile::tempdir().unwrap();
        let dataset = root.path().join("scaffold.jsonl");
        std::fs::write(
            &dataset,
            concat!(
                "{\"record_type\":\"element\",\"id\":\"file:a\",\"kind\":\"file\",\"language\":\"rust\",\"semantic_locator\":{\"kind\":\"file\",\"language\":\"rust\",\"repo_relative_path\":\"src/a.rs\"}}\n",
                "{\"record_type\":\"element\",\"id\":\"file:b\",\"kind\":\"file\",\"language\":\"rust\",\"semantic_locator\":{\"kind\":\"file\",\"language\":\"rust\",\"repo_relative_path\":\"src/b.rs\"}}\n",
                "{\"record_type\":\"element\",\"id\":\"file:shared\",\"kind\":\"file\",\"language\":\"rust\",\"semantic_locator\":{\"kind\":\"file\",\"language\":\"rust\",\"repo_relative_path\":\"src/shared.rs\"}}\n"
            ),
        )
        .unwrap();
        std::fs::create_dir(root.path().join(".elements")).unwrap();
        std::fs::write(
            root.path().join(".elements/elements.changes.jsonl"),
            concat!(
                "{\"schema_version\":\"elements.change/2.0\",\"record_type\":\"element_change\",\"change_id\":\"change:api\",\"revision\":1,\"action\":\"modify\",\"reason\":\"Implement API plan\",\"element_ids\":[\"file:a\"],",
                "\"anchors\":[{\"observed_element_id\":\"file:a\",\"observed_state_witness\":\"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"planned_element_id\":\"plan:candidate\",\"planned_element_revision_id\":\"plan-revision:candidate:2\",\"realization_binding_revision_id\":\"binding:candidate:2\"}],",
                "\"bead_refs\":[{\"reference_version\":\"4.0\",\"provider\":\"beads\",\"record_kind\":\"issue\",\"native_id\":\"work:api\"}],\"provenance\":\"managed\",\"producer\":\"agent:test\",\"recorded_at\":\"2026-07-23T00:00:00Z\",\"applicability\":{\"status\":\"applicable\",\"project_id\":\"project:test\",\"commit\":\"abc123\"},\"outcome\":\"completed\"}\n"
            ),
        )
        .unwrap();
        std::fs::write(
            root.path().join("elements.intent.jsonl"),
            concat!(
                "{\"schema_version\":\"elements.intent/2.0\",\"record_type\":\"planned_element\",\"id\":\"plan:composed\",\"provenance\":\"declared\",\"project_id\":\"project:test\",\"name\":\"Composed\",\"specificity\":\"capability\",\"lifecycle\":\"accepted\",\"realization\":\"composed\"}\n",
                "{\"schema_version\":\"elements.intent/2.0\",\"record_type\":\"planned_element\",\"id\":\"plan:candidate\",\"provenance\":\"declared\",\"project_id\":\"project:test\",\"migration\":{\"system_spec_version\":\"4.0\",\"source_schema_version\":\"1.1\",\"source_sequence\":1,\"source_record_digest\":\"sha256:1111111111111111111111111111111111111111111111111111111111111111\"},\"name\":\"Candidate\",\"specificity\":\"file\",\"lifecycle\":\"accepted\",\"realization\":\"expected\",\"parent_id\":\"plan:composed\",\"mappings\":[{\"id\":\"primary\",\"element_ids\":[\"file:a\"],\"cardinality\":\"one_or_more\"}]}\n",
                "{\"schema_version\":\"elements.intent/2.0\",\"record_type\":\"planned_element\",\"id\":\"plan:missing\",\"provenance\":\"declared\",\"project_id\":\"project:test\",\"name\":\"Missing\",\"specificity\":\"file\",\"lifecycle\":\"accepted\",\"realization\":\"expected\",\"mappings\":[{\"id\":\"primary\",\"element_ids\":[\"file:missing\"]}]}\n",
                "{\"schema_version\":\"elements.intent/2.0\",\"record_type\":\"planned_element\",\"id\":\"plan:multi\",\"provenance\":\"declared\",\"project_id\":\"project:test\",\"name\":\"Multi\",\"specificity\":\"file\",\"lifecycle\":\"accepted\",\"realization\":\"expected\",\"mappings\":[{\"id\":\"primary\",\"selector\":{\"kinds\":[\"file\"]},\"cardinality\":\"one_or_more\"}]}\n",
                "{\"schema_version\":\"elements.intent/2.0\",\"record_type\":\"planned_element\",\"id\":\"plan:overlap-a\",\"provenance\":\"declared\",\"project_id\":\"project:test\",\"name\":\"Overlap A\",\"specificity\":\"file\",\"lifecycle\":\"accepted\",\"realization\":\"expected\",\"mappings\":[{\"id\":\"primary\",\"element_ids\":[\"file:shared\"]}]}\n",
                "{\"schema_version\":\"elements.intent/2.0\",\"record_type\":\"planned_element\",\"id\":\"plan:overlap-b\",\"provenance\":\"declared\",\"project_id\":\"project:test\",\"name\":\"Overlap B\",\"specificity\":\"file\",\"lifecycle\":\"accepted\",\"realization\":\"expected\",\"mappings\":[{\"id\":\"primary\",\"semantic_locators\":[{\"kind\":\"file\",\"language\":\"rust\",\"repo_relative_path\":\"src/shared.rs\"}]}]}\n",
                "{\"schema_version\":\"elements.intent/2.0\",\"record_type\":\"planned_element\",\"id\":\"plan:concept\",\"provenance\":\"declared\",\"project_id\":\"project:test\",\"name\":\"Functional aspiration\",\"specificity\":\"conceptual\",\"lifecycle\":\"accepted\",\"realization\":\"unspecified\"}\n",
                "{\"schema_version\":\"elements.intent/2.0\",\"record_type\":\"planned_element\",\"id\":\"plan:abandoned\",\"provenance\":\"declared\",\"project_id\":\"project:test\",\"name\":\"Abandoned\",\"specificity\":\"file\",\"lifecycle\":\"not_applicable\",\"realization\":\"not_applicable\"}\n",
                "{\"schema_version\":\"elements.intent/3.0\",\"record_type\":\"planned_element\",\"id\":\"plan-revision:native:1\",\"planned_element_id\":\"plan:native\",\"revision\":1,\"content_witness\":\"sha256:9999999999999999999999999999999999999999999999999999999999999999\",\"recorded_at\":\"2026-07-23T00:00:00Z\",\"provenance\":\"declared\",\"project_id\":\"project:test\",\"name\":\"Native v5\",\"specificity\":\"file\",\"lifecycle\":\"accepted\",\"plan_kind\":\"concrete\",\"realization\":\"expected\",\"primary_realization\":{\"mechanism\":\"element_id\",\"element_id\":\"file:a\"},\"realization_binding_revision_id\":\"binding:native:1\"}\n"
            ),
        )
        .unwrap();
        std::fs::write(
            root.path().join("retained.intent.jsonl"),
            "{\"schema_version\":\"elements.intent/2.0\",\"record_type\":\"planned_element\",\"id\":\"plan:retained\",\"provenance\":\"declared\",\"project_id\":\"project:test\",\"migration\":{\"system_spec_version\":\"4.0\",\"source_schema_version\":\"1.1\",\"source_sequence\":9,\"source_record_digest\":\"sha256:9999999999999999999999999999999999999999999999999999999999999999\"},\"name\":\"Retained\",\"specificity\":\"file\",\"lifecycle\":\"accepted\",\"realization\":\"expected\",\"mappings\":[{\"id\":\"primary\",\"element_ids\":[\"file:a\"]}]}\n",
        )
        .unwrap();
        std::fs::write(root.path().join("malformed.intent.jsonl"), "{broken\n").unwrap();
        std::fs::write(
            root.path().join("native-only.intent.jsonl"),
            "{\"schema_version\":\"elements.intent/3.0\",\"record_type\":\"planned_element\",\"id\":\"plan-revision:native-only:1\",\"planned_element_id\":\"plan:native-only\",\"revision\":1,\"content_witness\":\"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"recorded_at\":\"2026-07-23T00:00:00Z\",\"provenance\":\"declared\",\"project_id\":\"project:test\",\"name\":\"Native only\",\"specificity\":\"file\",\"lifecycle\":\"accepted\",\"plan_kind\":\"concrete\",\"realization\":\"expected\",\"primary_realization\":{\"mechanism\":\"element_id\",\"element_id\":\"file:a\"},\"realization_binding_revision_id\":\"binding:native-only:1\"}\n",
        )
        .unwrap();
        let outside = tempfile::tempdir().unwrap();
        let outside_intent = outside.path().join("outside.intent.jsonl");
        std::fs::write(
            &outside_intent,
            "{\"schema_version\":\"elements.intent/2.0\",\"record_type\":\"planned_element\",\"id\":\"plan:outside\",\"provenance\":\"declared\",\"project_id\":\"project:test\",\"name\":\"Outside\",\"specificity\":\"file\",\"lifecycle\":\"accepted\",\"realization\":\"expected\",\"mappings\":[{\"id\":\"primary\",\"element_ids\":[\"file:a\"]}]}\n",
        )
        .unwrap();
        let messages = [
            request(
                1,
                method::INITIALIZE,
                json!({"protocol_name":protocol::PROTOCOL_NAME,"supported_versions":protocol::SUPPORTED_VERSIONS,"client":{"name":"viewer","version":"1"},"capabilities":{}}),
            ),
            request(2, method::OPEN, json!({"input":dataset})),
            request(
                3,
                method::ELEMENT_CHANGE,
                json!({"session_id":"session-1","revision":1,"id":"change:api"}),
            ),
            request(
                4,
                method::PLAN_MIGRATION_AUDIT,
                json!({"session_id":"session-1","revision":1,"page_size":6}),
            ),
            request(
                5,
                method::PLAN_MIGRATION_AUDIT,
                json!({"session_id":"session-1","revision":1,"page_size":6,"page_token":"plan-migration-audit-v1:6"}),
            ),
            request(
                6,
                method::ELEMENT_CHANGE,
                json!({"session_id":"session-1","revision":1,"id":"change:missing"}),
            ),
            request(
                7,
                method::PLAN_MIGRATION_AUDIT,
                json!({"session_id":"session-1","revision":1,"page_token":"bad-token"}),
            ),
            request(
                8,
                method::ELEMENT_CHANGE,
                json!({"session_id":"session-1","revision":1,"id":"change:api","project_id":"project:other"}),
            ),
            request(
                9,
                method::PLAN_MIGRATION_AUDIT,
                json!({"session_id":"session-1","revision":1,"intent_path":"retained.intent.jsonl"}),
            ),
            request(
                10,
                method::PLAN_MIGRATION_AUDIT,
                json!({"session_id":"session-1","revision":1,"intent_path":outside_intent}),
            ),
            request(
                11,
                method::PLAN_MIGRATION_AUDIT,
                json!({"session_id":"session-1","revision":1,"intent_path":"malformed.intent.jsonl"}),
            ),
            request(
                12,
                method::PLAN_MIGRATION_AUDIT,
                json!({"session_id":"session-1","revision":1,"intent_path":"native-only.intent.jsonl"}),
            ),
        ];
        let mut output = Vec::new();
        Server::new(&mut output, root.path().to_path_buf())
            .run(&mut BufReader::new(Cursor::new(input(&messages))))
            .unwrap();
        let mut reader = BufReader::new(Cursor::new(output));
        let mut replies = Vec::new();
        while let Some(message) = read_frame(&mut reader).unwrap() {
            replies.push(message);
        }
        let reply = |id| {
            replies
                .iter()
                .find(|message| message.id == Some(RequestId::Number(id)))
                .unwrap()
        };
        let initialized = reply(1).result.as_ref().unwrap();
        assert_eq!(initialized["capabilities"]["element_change_history"], true);
        for capability in [
            "planned_architecture",
            "planned_architecture_v5",
            "plan_migration_audit",
        ] {
            assert!(initialized["capabilities"].get(capability).is_none());
        }
        let change = reply(3).result.as_ref().unwrap();
        assert_eq!(change["data"]["schema_version"], "elements.change/2.0");
        assert_eq!(change["data"]["id"], "change:api");
        assert_eq!(change["data"]["revision"], 1);
        assert_eq!(change["data"]["action"], "modify");
        assert_eq!(change["data"]["reason"], "Implement API plan");
        assert_eq!(change["data"]["provenance"], "managed");
        assert_eq!(change["data"]["producer"], "agent:test");
        assert_eq!(change["data"]["outcome"], "completed");
        assert_eq!(
            change["data"]["content_witness"].as_str().unwrap().len(),
            71
        );
        assert!(
            change["data"]["content_witness"]
                .as_str()
                .unwrap()
                .starts_with("sha256:")
        );
        assert_eq!(change["data"]["availability"], "available");
        assert_eq!(change["data"]["applicability"], "applicable");
        assert_eq!(
            change["data"]["anchors"][0]["planned_element_revision_id"],
            "plan-revision:candidate:2"
        );
        assert_eq!(
            change["data"]["bead_refs"][0],
            json!({
                "reference_version": "4.0",
                "provider": "beads",
                "record_kind": "issue",
                "native_id": "work:api"
            })
        );
        let first = reply(4).result.as_ref().unwrap();
        assert_eq!(first["read_only"], true);
        assert_eq!(
            first["source_schema_versions"],
            json!(["elements.intent/2.0"])
        );
        assert_eq!(first["planned_record_count"], 8);
        assert_eq!(first["items"].as_array().unwrap().len(), 6);
        assert!(
            first["items"]
                .as_array()
                .unwrap()
                .iter()
                .all(|item| item["plan_id"] != "plan:native")
        );
        assert_eq!(first["next_page_token"], "plan-migration-audit-v1:6");
        assert_eq!(first["counts"]["concrete_one_to_one_candidate"], 1);
        assert_eq!(first["counts"]["missing_candidate"], 1);
        assert_eq!(first["counts"]["multi_match_needing_decomposition"], 1);
        assert_eq!(first["counts"]["overlap_needing_resolution"], 2);
        assert_eq!(first["counts"]["unmapped_conceptual_record"], 1);
        assert_eq!(first["counts"]["explicit_lifecycle_decision_needed"], 1);
        assert_eq!(first["counts"]["composed_compatible"], 1);
        let candidate = first["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["plan_id"] == "plan:candidate")
            .unwrap();
        assert_eq!(candidate["project_id"], "project:test");
        assert_eq!(
            candidate["migration"]["source_record_digest"],
            "sha256:1111111111111111111111111111111111111111111111111111111111111111"
        );
        assert_eq!(candidate["observed_ids"], json!(["file:a"]));
        assert_eq!(candidate["required_mapping_ids"], json!(["primary"]));
        assert_eq!(candidate["requires_human_review"], false);
        assert_eq!(
            candidate["reasons"],
            json!(["exactly one observed candidate resolves from required legacy mappings"])
        );
        let second = reply(5).result.as_ref().unwrap();
        assert_eq!(second["items"].as_array().unwrap().len(), 2);
        let overlap = second["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["plan_id"] == "plan:overlap-a")
            .unwrap();
        assert_eq!(overlap["category"], "overlap_needing_resolution");
        assert_eq!(overlap["disposition"], overlap["category"]);
        assert_eq!(overlap["requires_human_review"], true);
        assert_eq!(
            overlap["reasons"],
            json!(["another legacy plan claims the same singular observed candidate"])
        );
        assert_eq!(overlap["conflicting_plan_ids"], overlap["overlap_plan_ids"]);
        assert_eq!(
            reply(6).error.as_ref().unwrap().data.as_ref().unwrap().kind,
            "not_found"
        );
        assert_eq!(
            reply(7).error.as_ref().unwrap().data.as_ref().unwrap().kind,
            "invalid_input"
        );
        let mismatch = reply(8).error.as_ref().unwrap();
        assert_eq!(mismatch.data.as_ref().unwrap().kind, "invalid_input");
        assert_eq!(
            mismatch.data.as_ref().unwrap().details.as_ref().unwrap()["project_id"],
            "project:other"
        );
        let explicit = reply(9).result.as_ref().unwrap();
        assert_eq!(explicit["planned_record_count"], 1);
        assert_eq!(explicit["items"][0]["plan_id"], "plan:retained");
        assert_eq!(
            explicit["source_path"],
            root.path()
                .join("retained.intent.jsonl")
                .canonicalize()
                .unwrap()
                .display()
                .to_string()
        );
        let outside_error = reply(10).error.as_ref().unwrap();
        assert_eq!(outside_error.data.as_ref().unwrap().kind, "invalid_input");
        assert!(
            outside_error
                .message
                .contains("outside session repository authority")
        );
        assert_eq!(
            outside_error
                .data
                .as_ref()
                .unwrap()
                .details
                .as_ref()
                .unwrap()["path"],
            outside_intent.display().to_string()
        );
        let malformed = reply(11).error.as_ref().unwrap();
        assert_eq!(malformed.data.as_ref().unwrap().kind, "invalid_input");
        assert!(
            malformed
                .message
                .contains("invalid plan migration audit record")
        );
        assert_eq!(
            malformed.data.as_ref().unwrap().details.as_ref().unwrap()["line"],
            "1"
        );
        let no_legacy = reply(12).error.as_ref().unwrap();
        assert_eq!(no_legacy.data.as_ref().unwrap().kind, "invalid_input");
        assert!(
            no_legacy
                .message
                .contains("requires at least one legacy planned element")
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn native_v6_authority_cache_is_revision_scoped_and_inline_isolated() {
        let root = tempfile::tempdir().unwrap();
        let elements = root.path().join(".elements");
        fs::create_dir_all(&elements).unwrap();
        let dataset = elements.join("elements.scaffold.jsonl");
        fs::copy(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/ccsm/minimal.jsonl"),
            &dataset,
        )
        .unwrap();
        fs::copy(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../testdata/specification-v6/wire-contracts.jsonl"),
            elements.join("elements.v6.jsonl"),
        )
        .unwrap();
        fs::write(elements.join("elements.changes.jsonl"), "").unwrap();

        let mut output = Vec::new();
        let mut server = Server::new(&mut output, root.path().to_path_buf());
        server
            .handle(request(
                1,
                method::INITIALIZE,
                json!({
                    "protocol_name": protocol::PROTOCOL_NAME,
                    "supported_versions": protocol::SUPPORTED_VERSIONS,
                    "client": {"name": "cache-test", "version": "1"},
                    "capabilities": {}
                }),
            ))
            .unwrap();
        server
            .handle(request(2, method::OPEN, json!({"input": dataset})))
            .unwrap();

        let (first, first_hit) = server.native_assertion_dataset(None).unwrap();
        assert!(!first_hit);
        assert_eq!(server.native_v6_cache.as_ref().unwrap().revision, 1);
        let first_pointer = Arc::as_ptr(&first);
        let (second, second_hit) = server.native_assertion_dataset(None).unwrap();
        assert!(second_hit);
        assert_eq!(Arc::as_ptr(&second), first_pointer);

        let (_, inline_hit) = server
            .native_assertion_dataset(Some(&ArchitectureAssertionAuthority::default()))
            .unwrap();
        assert!(!inline_hit);
        assert_eq!(
            Arc::as_ptr(&server.native_v6_cache.as_ref().unwrap().dataset),
            first_pointer
        );

        let (_, first_derived, _, first_index_hit, first_index_builds, _, _) =
            server.native_assertion_query_state(None).unwrap();
        assert!(!first_index_hit);
        assert_eq!(first_index_builds, 1);
        assert!(!first_derived.raw_assertions_by_revision_id.is_empty());
        assert!(!first_derived.raw_observed_by_revision_id.is_empty());
        let (assertion_revision_id, assertion) = first_derived
            .raw_assertions_by_revision_id
            .iter()
            .next()
            .unwrap();
        assert!(native_show_lookup_candidates(assertion.assertion_id.as_str(), &first_derived) > 0);
        assert!(native_show_lookup_candidates(assertion_revision_id, &first_derived) > 0);
        assert_eq!(
            native_show_lookup_candidates(
                &format!("architecture:assertion:{assertion_revision_id}"),
                &first_derived,
            ),
            1
        );
        assert_eq!(
            native_show_lookup_candidates(
                &format!("architecture:ellipsis:{assertion_revision_id}"),
                &first_derived,
            ),
            1
        );
        let (observed_revision_id, observed) = first_derived
            .raw_observed_by_revision_id
            .iter()
            .find(|(_, observed)| observed.id.as_str() == "el:extra")
            .or_else(|| first_derived.raw_observed_by_revision_id.iter().next())
            .unwrap();
        assert_eq!(
            native_show_lookup_candidates(observed.id.as_str(), &first_derived),
            1
        );
        assert_eq!(
            native_show_lookup_candidates(observed_revision_id, &first_derived),
            1
        );
        assert!(
            first_derived
                .projection_rows
                .iter()
                .all(|row| { native_show_lookup_candidates(&row.id, &first_derived) > 0 })
        );
        assert_eq!(
            native_show_lookup_candidates("assertion:missing", &first_derived),
            0
        );
        assert!(
            first_derived
                .assertion_revision_ids_by_id
                .values()
                .all(|ids| ids.windows(2).all(|pair| pair[0] < pair[1]))
        );
        assert!(
            first_derived
                .observed_revision_ids_by_id
                .values()
                .all(|ids| ids.windows(2).all(|pair| pair[0] < pair[1]))
        );

        let (_, second_derived, _, second_index_hit, second_index_builds, _, _) =
            server.native_assertion_query_state(None).unwrap();
        assert!(second_index_hit);
        assert_eq!(second_index_builds, 0);
        assert_eq!(Arc::as_ptr(&first_derived), Arc::as_ptr(&second_derived));

        let (_, inline_derived, _, inline_index_hit, inline_index_builds, _, _) = server
            .native_assertion_query_state(Some(&ArchitectureAssertionAuthority::default()))
            .unwrap();
        assert!(!inline_index_hit);
        assert_eq!(inline_index_builds, 1);
        assert!(inline_derived.raw_assertions_by_revision_id.is_empty());
        assert!(inline_derived.raw_observed_by_revision_id.is_empty());
        assert_eq!(
            Arc::as_ptr(
                server
                    .native_v6_cache
                    .as_ref()
                    .unwrap()
                    .derived
                    .as_ref()
                    .unwrap(),
            ),
            Arc::as_ptr(&first_derived)
        );

        assert!(
            server
                .structural_read_cache
                .insert("before-reopen".into(), Value::Null, 1)
        );
        server
            .handle(request(3, method::OPEN, json!({"input": dataset})))
            .unwrap();
        assert_eq!(server.revision, 2);
        assert!(server.native_v6_cache.is_none());
        assert!(server.structural_read_cache.is_empty());

        let replacement = Arc::new(elements_app::change_provider::LoadedV6WorkflowDataset {
            v6_records: Vec::new(),
            change_records: Vec::new(),
        });
        server.native_v6_cache = Some(NativeV6AuthorityCache {
            revision: server.revision,
            dataset: Arc::clone(&replacement),
            derived: None,
        });
        server
            .handle(request(
                4,
                method::REFRESH,
                json!({"session_id":"session-2"}),
            ))
            .unwrap();
        assert_eq!(server.revision, 2);
        assert_eq!(
            Arc::as_ptr(&server.native_v6_cache.as_ref().unwrap().dataset),
            Arc::as_ptr(&replacement)
        );
    }

    #[test]
    fn failed_refresh_preserves_resident_model_and_revision() {
        let temp = tempfile::tempdir().unwrap();
        assert!(
            std::process::Command::new("git")
                .args(["init", "--quiet"])
                .current_dir(temp.path())
                .status()
                .unwrap()
                .success()
        );
        std::fs::create_dir_all(temp.path().join("src")).unwrap();
        std::fs::create_dir_all(temp.path().join(elements_app::DEFAULT_SCAFFOLD)).unwrap();
        std::fs::write(temp.path().join("src/lib.rs"), "pub fn failure_safe() {}\n").unwrap();
        let authored = temp.path().join(".elements/elements.v6.jsonl");
        let history = temp.path().join(DEFAULT_CHANGE_LEDGER);
        std::fs::write(&authored, b"authored sentinel\n").unwrap();
        std::fs::write(&history, b"history sentinel\n").unwrap();
        let mut output = Vec::new();
        let mut server = Server::new(&mut output, temp.path().to_path_buf());
        server.handle(request(1,method::INITIALIZE,json!({"protocol_name":protocol::PROTOCOL_NAME,"supported_versions":protocol::SUPPORTED_VERSIONS,"client":{"name":"x","version":"1"},"capabilities":{}}))).unwrap();
        server
            .handle(request(2, method::OPEN, json!({"input":""})))
            .unwrap();
        let old_nodes = server.context().unwrap().model.elements().count();
        server
            .handle(request(
                3,
                method::REFRESH,
                json!({"session_id":"session-1"}),
            ))
            .unwrap();
        assert_eq!(server.revision, 1);
        assert_eq!(
            server.context().unwrap().model.elements().count(),
            old_nodes
        );
        assert_eq!(std::fs::read(&authored).unwrap(), b"authored sentinel\n");
        assert_eq!(std::fs::read(&history).unwrap(), b"history sentinel\n");
        let mut reader = BufReader::new(Cursor::new(output));
        let mut refresh_error = None;
        while let Some(m) = read_frame(&mut reader).unwrap() {
            if m.id == Some(RequestId::Number(3)) {
                refresh_error = m.error;
            }
        }
        assert!(refresh_error.is_some());
    }
}
