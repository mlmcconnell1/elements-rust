//! Long-lived, transport-adapted viewer session server.

use std::{
    collections::BTreeSet,
    io::{self, BufRead, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, mpsc},
};

use elements_app::{
    DatasetContext, MachineError,
    freshness::{FreshnessOptions, assess},
    robot_analysis::shortest_path_response,
    robot_graph::{GraphFilter, cycles_response, graph_page, hotspots_response},
    robot_impact::{ChangeMode, ImpactService},
    robot_layers::{LayersOptions, layers},
    robot_plan::{PlanOptions, plan, plan_node},
    robot_read::{
        RobotFilter, filter_facets, filtered_ids, hierarchy, legacy_hierarchy, node,
        search_cancellable,
    },
    robot_reconcile::{IntentEvaluationOptions, policy, reconciliation},
};
use elements_schema::ElementKind;
use elements_session_protocol::{
    self as protocol, AnalysisParams, CancelParams, HierarchyParams, InitializeParams,
    InitializeResult, Message, NodeParams, OpenParams, OpenResult, PeerInfo, ProgressEvent,
    RefreshCompleteEvent, RequestId, ResponseError, SearchParams, ServerCapabilities, VersionRange,
    ViewParams, error_code, event, method,
};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

const JSON_RPC: &str = "2.0";
const REQUEST_QUEUE_CAPACITY: usize = 64;

/// Reads one bounded Content-Length frame, returning `None` at clean EOF.
///
/// # Errors
/// Returns an I/O or invalid-data error for malformed, truncated, or oversized frames.
pub fn read_frame<R: BufRead>(reader: &mut R) -> io::Result<Option<Message>> {
    let mut length = None;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            return if length.is_none() {
                Ok(None)
            } else {
                Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "incomplete session header",
                ))
            };
        }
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
        .map(Some)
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

#[allow(clippy::struct_excessive_bools)] // Independent lifecycle and negotiated capability flags.
pub struct Server<W> {
    writer: W,
    working_directory: PathBuf,
    initialized: bool,
    shutdown: bool,
    session_id: Option<String>,
    revision: u64,
    context: Option<DatasetContext>,
    cancelled: Arc<Mutex<BTreeSet<RequestId>>>,
    pending: Arc<Mutex<BTreeSet<RequestId>>>,
    progress_enabled: bool,
    invalidation_enabled: bool,
    progressive_hierarchy_enabled: bool,
}

impl<W: Write> Server<W> {
    pub fn new(writer: W, working_directory: PathBuf) -> Self {
        Self {
            writer,
            working_directory,
            initialized: false,
            shutdown: false,
            session_id: None,
            revision: 0,
            context: None,
            cancelled: Arc::new(Mutex::new(BTreeSet::new())),
            pending: Arc::new(Mutex::new(BTreeSet::new())),
            progress_enabled: false,
            invalidation_enabled: false,
            progressive_hierarchy_enabled: false,
        }
    }

    /// Serves frames until `exit` or clean EOF.
    ///
    /// # Errors
    /// Returns an error only for transport failures; request failures are framed responses.
    ///
    /// # Panics
    /// Panics only if a session worker previously panicked while holding the cancellation registry.
    pub fn run<R: BufRead + Send>(&mut self, reader: &mut R) -> io::Result<()> {
        let (sender, receiver) = mpsc::sync_channel(REQUEST_QUEUE_CAPACITY);
        let cancelled = Arc::clone(&self.cancelled);
        let pending = Arc::clone(&self.pending);
        let read_error = Arc::new(Mutex::new(None));
        let reader_error = Arc::clone(&read_error);
        std::thread::scope(|scope| -> io::Result<()> {
            scope.spawn(move || {
                loop {
                    match read_frame(reader) {
                        Ok(Some(message)) => {
                            if message.method.as_deref() == Some(method::CANCEL)
                                && let Ok(params) = parse::<CancelParams>(message.params.clone())
                            {
                                let is_pending = pending.lock().unwrap().contains(&params.id);
                                let mut cancellations = cancelled.lock().unwrap();
                                if is_pending || cancellations.len() < REQUEST_QUEUE_CAPACITY {
                                    cancellations.insert(params.id);
                                }
                                continue;
                            }
                            let request_id = message.id.clone();
                            if let Some(id) = request_id.as_ref() {
                                pending.lock().unwrap().insert(id.clone());
                            }
                            if sender.send(message).is_err() {
                                if let Some(id) = request_id.as_ref() {
                                    pending.lock().unwrap().remove(id);
                                }
                                break;
                            }
                        }
                        Ok(None) => break,
                        Err(error) => {
                            *reader_error.lock().unwrap() = Some(error);
                            break;
                        }
                    }
                }
            });
            while let Ok(message) = receiver.recv() {
                let request_id = message.id.clone();
                let exit = self.handle(message)?;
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
        match self.handle_inner(message) {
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
        let request_id = message.id.clone();
        match name {
            method::OPEN => self.open(message)?,
            method::HIERARCHY => {
                let p: HierarchyParams = parse(message.params)?;
                self.require_session(&p.view.session_id)?;
                self.require_revision(p.view.revision)?;
                let value = if self.progressive_hierarchy_enabled {
                    hierarchy(
                        self.context()?,
                        &filter(&p.view),
                        p.parent_id.as_deref(),
                        self.revision,
                        p.view.page.page_token.as_deref(),
                        p.view.page.page_size.map(|v| v as usize),
                    )
                } else {
                    legacy_hierarchy(
                        self.context()?,
                        &filter(&p.view),
                        p.view.page.page_token.as_deref(),
                        p.view.page.page_size.map(|v| v as usize),
                    )
                }
                .map_err(machine_io)?;
                self.cancel_checkpoint(request_id.as_ref())?;
                self.result(message.id, json!({"revision": self.revision, "items": value.items, "next_page_token": value.next_page_token, "truncated": value.truncated}))?;
            }
            method::NODE => {
                let p: NodeParams = parse(message.params)?;
                self.require_session(&p.session_id)?;
                self.require_revision(p.revision)?;
                let value = node(
                    self.context()?,
                    &p.id,
                    &RobotFilter {
                        limit: Some(p.page.page_size.unwrap_or(200).clamp(1, 1000) as usize),
                        ..RobotFilter::default()
                    },
                )
                .map_err(machine_io)?;
                self.cancel_checkpoint(request_id.as_ref())?;
                self.result(
                    message.id,
                    json!({"revision": self.revision, "data": value}),
                )?;
            }
            method::PLAN_HIERARCHY => {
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
                        json!({
                            "id": node.id,
                            "name": node.name,
                            "specificity": node.specificity,
                            "lifecycle": node.lifecycle,
                            "realization": node.realization,
                            "parent_id": node.parent_id,
                            "applicable": node.resolution_status != "not_applicable",
                            "conformance": node.conformance,
                            "actionable": node.actionable,
                            "children": [],
                            "total_children": node.child_ids.len(),
                            "children_truncated": false
                        })
                    })
                    .collect::<Vec<_>>();
                self.cancel_checkpoint(request_id.as_ref())?;
                self.result(
                    message.id,
                    json!({"revision":self.revision,"items":items,"next_page_token":value.next_offset.map(|next|format!("plan-hierarchy-v1:{next}")),"truncated":value.truncated}),
                )?;
            }
            method::PLAN_NODE => {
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
                let total = value
                    .node
                    .mappings
                    .len()
                    .max(value.node.child_ids.len())
                    .max(value.relationships.len());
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
                value.relationships = page_slice(value.relationships, offset, end);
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
                self.cancel_checkpoint(request_id.as_ref())?;
                self.result(
                    message.id,
                    json!({"revision":self.revision,"data":{"id":node.id,"name":node.name,"specificity":node.specificity,"lifecycle":node.lifecycle,"realization":node.realization,"parent_id":node.parent_id,"description":node.description,"provenance":node.provenance,"confidence":node.confidence,"source":null,"applicable":node.resolution_status!="not_applicable","conformance":node.conformance,"actionable":node.actionable,"applicability":null,"mappings":mappings,"relationships":relationships,"child_ids":node.child_ids,"findings":[],"truncated":truncated},"next_page_token":truncated.then(||format!("plan-node-v1:{end}"))}),
                )?;
            }
            method::SEARCH => {
                let p: SearchParams = parse(message.params)?;
                self.require_session(&p.view.session_id)?;
                self.require_revision(p.view.revision)?;
                self.progress("search", "searching", 0, 1)?;
                let mut search_filter = filter(&p.view);
                search_filter.limit = None;
                let cancellation = Arc::clone(&self.cancelled);
                let search_id = request_id.clone();
                let mut value =
                    search_cancellable(self.context()?, &p.query, &search_filter, || {
                        search_id
                            .as_ref()
                            .is_some_and(|id| cancellation.lock().unwrap().contains(id))
                    })
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::Interrupted, "request_cancelled")
                    })?;
                let offset =
                    decode_search_token(p.view.page.page_token.as_deref()).map_err(machine_io)?;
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
                let page_size = p.view.page.page_size.unwrap_or(200).clamp(1, 1000) as usize;
                let end = offset.saturating_add(page_size).min(value.results.len());
                value.results = value.results.drain(offset..end).collect();
                let truncated = end < value.total_matches;
                self.cancel_checkpoint(request_id.as_ref())?;
                self.result(
                    message.id,
                    json!({"revision": self.revision, "data": value, "next_page_token":truncated.then(||format!("search-v1:{end}")), "truncated":truncated}),
                )?;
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
                let offset = decode_offset_token("graph-v1:", p.view.page.page_token.as_deref())
                    .map_err(machine_io)?;
                let value = graph_page(
                    &self.context()?.model,
                    &graph_filter(&p.view, Some(self.context()?)),
                    p.root_id.as_deref(),
                    p.depth.unwrap_or(1).min(20) as usize,
                    offset,
                    p.view.page.page_size.unwrap_or(200).clamp(1, 1000) as usize,
                );
                if offset > value.total_nodes {
                    return Err(machine_io(
                        MachineError::new(
                            elements_app::ErrorKind::InvalidInput,
                            "graph page token is beyond the available nodes",
                            true,
                        )
                        .with_detail("page_token", p.view.page.page_token.unwrap_or_default()),
                    ));
                }
                self.cancel_checkpoint(request_id.as_ref())?;
                self.result(
                    message.id,
                    json!({"revision": self.revision, "data": value.graph, "total_nodes":value.total_nodes,"next_page_token":value.next_page_offset.map(|offset|format!("graph-v1:{offset}")),"truncated":value.truncated}),
                )?;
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
                }
                if let Some(groups) = value.get_mut("layers").and_then(Value::as_array_mut)
                    && groups.len() > page_size
                {
                    groups.truncate(page_size);
                    value["truncated"] = Value::Bool(true);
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
            method::POLICY | method::RECONCILE => {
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
                let (mut findings, status, intent_path) = if name == method::POLICY {
                    let value = policy(self.context()?, &options).map_err(machine_io)?;
                    let findings = value.violations;
                    (
                        serde_json::to_value(findings).map_err(io::Error::other)?,
                        value.status,
                        value.intent_path,
                    )
                } else {
                    let value = reconciliation(self.context()?, &options).map_err(machine_io)?;
                    let findings = value.result.findings;
                    (
                        serde_json::to_value(findings).map_err(io::Error::other)?,
                        value.status,
                        value.intent_path,
                    )
                };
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
                let item_kind = if name == method::POLICY {
                    "policy_violation"
                } else {
                    "reconciliation_finding"
                };
                let items = findings.as_array().into_iter().flatten().map(|finding| json!({"id":finding["id"],"kind":item_kind,"display_name":finding["message"],"data":finding})).collect::<Vec<_>>();
                let truncated = end < total_findings;
                self.cancel_checkpoint(request_id.as_ref())?;
                self.result(
                    message.id,
                    json!({"revision":self.revision,"status":status,"intent_path":intent_path,"findings":findings,"items":items,"total_findings":total_findings,"next_page_token":truncated.then(||format!("analysis-v1:{end}")),"truncated":truncated}),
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
                },
            )?;
        }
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
                    policy: true,
                    reconciliation: true,
                    progressive_hierarchy: true,
                    planned_architecture: true,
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

    fn open(&mut self, message: Message) -> io::Result<()> {
        let params: OpenParams = parse(message.params)?;
        let context = DatasetContext::load(Some(Path::new(&params.input)), &self.working_directory)
            .map_err(machine_io)?;
        self.context = Some(context);
        self.revision += 1;
        let id = format!("session-{}", self.revision);
        self.session_id = Some(id.clone());
        self.result(
            message.id,
            serde_json::to_value(OpenResult {
                session_id: id.clone(),
                revision: self.revision,
            })
            .map_err(io::Error::other)?,
        )?;
        if self.invalidation_enabled {
            self.notify(
                event::MODEL_CHANGED,
                &protocol::RevisionEvent {
                    session_id: id,
                    revision: self.revision,
                },
            )?;
        }
        Ok(())
    }

    fn refresh(&mut self, message: Message) -> io::Result<()> {
        let params: protocol::RefreshParams = parse(message.params)?;
        self.require_session(&params.session_id)?;
        self.progress("refresh", "reloading architecture", 0, 1)?;
        let dataset = self.context()?.dataset_path.clone();
        self.context = Some(
            DatasetContext::load(Some(&dataset), &self.working_directory).map_err(machine_io)?,
        );
        self.revision += 1;
        let id = self.session_id.clone().unwrap_or_default();
        let report = assess(self.context()?, &FreshnessOptions::default());
        let fresh = report.current;
        let freshness = if fresh { "fresh" } else { "stale" }.to_owned();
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
                self.notify(event::POLICY_CHANGED, &changed)?;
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
        self.progress("refresh", "complete", 1, 1)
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
        kinds.extend([ElementKind::File, ElementKind::Package]);
    }
    GraphFilter {
        production_only: p.scope == "production",
        tests_only: p.scope == "tests",
        kinds,
        limit: Some(p.page.page_size.unwrap_or(200).clamp(1, 1000) as usize),
        allowed_ids: context.map(|context| filtered_ids(context, &filter(p))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufReader, Cursor};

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
    fn input(messages: &[Message]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for message in messages {
            write_frame(&mut bytes, message).unwrap();
        }
        bytes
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
    fn repository_stays_resident_refreshes_and_cancellation_is_structured() {
        let dataset =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/ccsm/minimal.jsonl");
        let messages = [
            request(
                1,
                method::INITIALIZE,
                json!({"protocol_name": protocol::PROTOCOL_NAME, "supported_versions": protocol::SUPPORTED_VERSIONS, "client":{"name":"test","version":"1"}, "capabilities":{"progress_events":true,"invalidation_events":true}}),
            ),
            request(2, method::OPEN, json!({"input": dataset})),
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
        Server::new(&mut output, PathBuf::from("."))
            .run(&mut BufReader::new(Cursor::new(input(&messages))))
            .unwrap();
        let mut reader = BufReader::new(Cursor::new(output));
        let mut replies = Vec::new();
        while let Some(message) = read_frame(&mut reader).unwrap() {
            replies.push(message);
        }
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
        for id in 0..(REQUEST_QUEUE_CAPACITY * 4) {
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
            REQUEST_QUEUE_CAPACITY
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
            .result
            .as_ref()
            .unwrap();
        assert_eq!(graph_first["data"]["nodes"].as_array().unwrap().len(), 1);
        assert_eq!(graph_first["truncated"], true);
        assert_eq!(graph_first["next_page_token"], "graph-v1:1");
        assert_ne!(graph_first["data"]["nodes"], graph_second["data"]["nodes"]);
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
                6,
                method::POLICY,
                json!({"session_id":"session-1","revision":1}),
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
                json!({"session_id":"session-1","revision":2,"kinds":oversized_kinds}),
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
        for id in [6, 7] {
            assert_eq!(result(id)["revision"], 1);
            assert!(result(id)["items"].as_array().is_some());
        }
        assert_eq!(result(6)["status"], "no_intent_loaded");
        assert!(result(7)["findings"].as_array().is_some());
        assert_eq!(result(8)["revision"], 2);
        assert_eq!(result(9)["data"]["kinds"].as_array().unwrap().len(), 200);
        assert_eq!(result(9)["data"]["truncated"], true);
        let event_names = replies
            .iter()
            .filter_map(|m| m.method.as_deref())
            .collect::<Vec<_>>();
        let tail = &event_names[event_names.len() - 3..];
        assert_eq!(
            tail,
            [
                event::MODEL_CHANGED,
                event::FRESHNESS_CHANGED,
                event::REFRESH_COMPLETE
            ]
        );
        let init = result(1);
        assert_eq!(init["capabilities"]["policy"], true);
        assert_eq!(init["capabilities"]["reconciliation"], true);
    }

    #[test]
    #[allow(clippy::too_many_lines)] // one framed session proves pagination and plan filtering together
    fn planned_views_are_revisioned_bounded_and_capability_advertised() {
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
        assert_eq!(
            reply(1).result.as_ref().unwrap()["capabilities"]["planned_architecture"],
            true
        );
        let roots = reply(3).result.as_ref().unwrap();
        assert_eq!(roots["items"].as_array().unwrap().len(), 1);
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
        assert_eq!(
            proposed_package["data"]["mappings"][0]["status"],
            "not_evaluated"
        );
        assert_eq!(
            proposed_package["data"]["mappings"][0]["observed_ids"],
            json!([])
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
    fn failed_refresh_preserves_resident_model_and_revision() {
        let temp = tempfile::tempdir().unwrap();
        let dataset = temp.path().join("data.jsonl");
        std::fs::copy(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/ccsm/minimal.jsonl"),
            &dataset,
        )
        .unwrap();
        let mut output = Vec::new();
        let mut server = Server::new(&mut output, temp.path().to_path_buf());
        server.handle(request(1,method::INITIALIZE,json!({"protocol_name":protocol::PROTOCOL_NAME,"supported_versions":protocol::SUPPORTED_VERSIONS,"client":{"name":"x","version":"1"},"capabilities":{}}))).unwrap();
        server
            .handle(request(2, method::OPEN, json!({"input":dataset})))
            .unwrap();
        let old_nodes = server.context().unwrap().model.elements().count();
        std::fs::write(&dataset, b"not json\n").unwrap();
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
