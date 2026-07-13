//! Long-lived, transport-adapted viewer session server.

use std::{
    collections::BTreeSet,
    io::{self, BufRead, Write},
    path::{Path, PathBuf},
};

use arch_app::{
    DatasetContext, MachineError,
    robot_analysis::shortest_path_response,
    robot_graph::{GraphFilter, cycles_response, graph_response, hotspots_response},
    robot_layers::{LayersOptions, layers},
    robot_read::{RobotFilter, hierarchy, node, search},
};
use arch_session_protocol::{
    self as protocol, AnalysisParams, CancelParams, InitializeParams, InitializeResult, Message,
    NodeParams, OpenParams, OpenResult, PeerInfo, ProgressEvent, RefreshCompleteEvent, RequestId,
    ResponseError, SearchParams, ServerCapabilities, VersionRange, ViewParams, error_code, event,
    method,
};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

const JSON_RPC: &str = "2.0";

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
    cancelled: BTreeSet<RequestId>,
    progress_enabled: bool,
    invalidation_enabled: bool,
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
            cancelled: BTreeSet::new(),
            progress_enabled: false,
            invalidation_enabled: false,
        }
    }

    /// Serves frames until `exit` or clean EOF.
    ///
    /// # Errors
    /// Returns an error only for transport failures; request failures are framed responses.
    pub fn run<R: BufRead>(&mut self, reader: &mut R) -> io::Result<()> {
        while let Some(message) = read_frame(reader)? {
            if self.handle(message)? {
                break;
            }
        }
        Ok(())
    }

    fn handle(&mut self, message: Message) -> io::Result<bool> {
        let id = message.id.clone();
        match self.handle_inner(message) {
            Ok(exit) => Ok(exit),
            Err(error) => {
                let text = error.to_string();
                let (code, kind, retryable) = if text.starts_with("revision_conflict:") {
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
            self.cancelled.insert(params.id);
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
            .is_some_and(|id| self.cancelled.remove(id))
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
        match name {
            method::OPEN => self.open(message)?,
            method::HIERARCHY => {
                let p: ViewParams = parse(message.params)?;
                self.require_session(&p.session_id)?;
                self.require_revision(p.revision)?;
                let value = hierarchy(
                    self.context()?,
                    &filter(&p),
                    p.page.page_token.as_deref(),
                    p.page.page_size.map(|v| v as usize),
                )
                .map_err(machine_io)?;
                self.result(message.id, json!({"revision": self.revision, "items": value.items, "next_page_token": value.next_page_token, "truncated": value.truncated}))?;
            }
            method::NODE => {
                let p: NodeParams = parse(message.params)?;
                self.require_session(&p.session_id)?;
                self.require_revision(p.revision)?;
                let value =
                    node(self.context()?, &p.id, &RobotFilter::default()).map_err(machine_io)?;
                self.result(
                    message.id,
                    json!({"revision": self.revision, "data": value}),
                )?;
            }
            method::SEARCH => {
                let p: SearchParams = parse(message.params)?;
                self.require_session(&p.view.session_id)?;
                self.require_revision(p.view.revision)?;
                let value = search(self.context()?, &p.query, &filter(&p.view));
                self.result(
                    message.id,
                    json!({"revision": self.revision, "data": value}),
                )?;
            }
            method::GRAPH => {
                let p: protocol::GraphParams = parse(message.params)?;
                self.require_session(&p.view.session_id)?;
                self.require_revision(p.view.revision)?;
                let value = graph_response(&self.context()?.model, &graph_filter(&p.view));
                self.result(
                    message.id,
                    json!({"revision": self.revision, "data": value}),
                )?;
            }
            method::GRAPH_PATH => {
                let p: protocol::PathParams = parse(message.params)?;
                self.require_session(&p.view.session_id)?;
                self.require_revision(p.view.revision)?;
                let value = shortest_path_response(self.context()?, &p.from_id, &p.to_id);
                self.result(
                    message.id,
                    json!({"revision": self.revision, "data": value}),
                )?;
            }
            method::CYCLES => {
                let p: ViewParams = parse(message.params)?;
                self.require_session(&p.session_id)?;
                self.require_revision(p.revision)?;
                let value = cycles_response(&self.context()?.model, &graph_filter(&p));
                self.result(
                    message.id,
                    json!({"revision": self.revision, "data": value}),
                )?;
            }
            method::HOTSPOTS => {
                let p: ViewParams = parse(message.params)?;
                self.require_session(&p.session_id)?;
                self.require_revision(p.revision)?;
                let value = hotspots_response(&self.context()?.model, &graph_filter(&p));
                self.result(
                    message.id,
                    json!({"revision": self.revision, "data": value}),
                )?;
            }
            method::LAYERS => {
                let p: ViewParams = parse(message.params)?;
                self.require_session(&p.session_id)?;
                self.require_revision(p.revision)?;
                let value = layers(
                    self.context()?,
                    &LayersOptions {
                        scope: p.scope,
                        kind_names: p.kinds,
                        limit: p.page.page_size.map(|v| v as usize),
                        ..LayersOptions::default()
                    },
                );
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
            method::IMPACT | method::POLICY | method::RECONCILE => {
                let p: AnalysisParams = parse(message.params)?;
                self.require_session(&p.session_id)?;
                self.require_revision(p.revision)?;
                self.error(
                    message.id,
                    error_code::METHOD_NOT_FOUND,
                    "service not available in this engine build",
                    "unsupported_capability",
                    false,
                    None,
                )?;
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
                    name: "arch-core".into(),
                    version: env!("CARGO_PKG_VERSION").into(),
                },
                capabilities: ServerCapabilities {
                    cancellation: true,
                    pagination: true,
                    refresh: true,
                    impact: false,
                    reconciliation: false,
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
        let dataset = self.context()?.dataset_path.clone();
        self.context = Some(
            DatasetContext::load(Some(&dataset), &self.working_directory).map_err(machine_io)?,
        );
        self.revision += 1;
        let id = self.session_id.clone().unwrap_or_default();
        self.result(
            message.id,
            json!({"revision": self.revision, "data": {"fresh": true}}),
        )?;
        self.notify(
            event::REFRESH_COMPLETE,
            &RefreshCompleteEvent {
                session_id: id,
                revision: self.revision,
                fresh: true,
            },
        )
    }

    fn context(&self) -> io::Result<&DatasetContext> {
        self.context.as_ref().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotConnected,
                "session/open must be called first",
            )
        })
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
#[allow(clippy::needless_pass_by_value)] // Designed for direct use with Result::map_err.
fn machine_io(error: MachineError) -> io::Error {
    io::Error::other(format!("{}: {}", error.kind.as_str(), error.message))
}
fn filter(p: &ViewParams) -> RobotFilter {
    RobotFilter {
        scope: p.scope.clone(),
        kinds: p.kinds.clone(),
        limit: p.page.page_size.map(|v| v as usize),
        compact: false,
    }
}
fn graph_filter(p: &ViewParams) -> GraphFilter {
    GraphFilter {
        production_only: p.scope == "production",
        tests_only: p.scope == "tests",
        limit: p.page.page_size.map(|v| v as usize),
        ..GraphFilter::default()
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
            1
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
    }

    #[test]
    fn hierarchy_pages_preserve_revision_truncation_and_child_shape() {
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
                method::HIERARCHY,
                json!({"session_id":"session-1","revision":1,"page_size":1}),
            ),
            request(
                4,
                method::HIERARCHY,
                json!({"session_id":"session-1","revision":1,"page_size":1,"page_token":"hierarchy-v1:1"}),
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
        assert_eq!(first["next_page_token"], "hierarchy-v1:1");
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
}
