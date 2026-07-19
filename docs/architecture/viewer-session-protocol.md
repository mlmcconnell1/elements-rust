# Viewer session protocol 1.0

The Go viewer and Rust engine communicate over stdin/stdout using JSON-RPC 2.0 messages. Each UTF-8 JSON message is framed as `Content-Length: N\r\n\r\n` followed by exactly `N` bytes. Frames larger than 16 MiB are rejected. Stdout is reserved for frames; diagnostics use stderr.

The language-neutral manifest is [`protocol/viewer-session-v1.json`](../../protocol/viewer-session-v1.json). Rust bindings live in `elements-session-protocol`; the Go viewer validates its bindings against the same manifest.

## Lifecycle and compatibility

The client sends `initialize` first with protocol name, its inclusive `major.minor` supported range, client identity, and capabilities. The server selects the highest mutually supported version and returns it as `negotiated_version`. With no intersection it returns error `-32003` and `data.kind=incompatible_protocol`, including its supported range in `details`. Unknown object fields and unknown advertised capabilities are ignored, so optional fields, methods, events, and error data may be added compatibly. Removing or changing existing fields, meanings, method names, framing, or error codes requires a new major protocol version.

After initialization, `session/open` loads an input and returns an opaque session ID and monotonically increasing revision. Read responses include the revision that produced them. Refresh and other mutations publish `session/revision`; `session/invalidated` tells the viewer to discard cached data. A request that requires a current view may carry a revision and receives `revision_conflict` when stale.

Long lists use `page_size` and an opaque `page_token`, returning `items`, `revision`, and optional `next_page_token`. Tokens are scoped to the request, session, and revision and become invalid after revision changes.

`view/hierarchy` returns package roots with bounded first-level Rust
`crate_target` and `module` expansion. Every row reports `total_children` and
`children_truncated`, so clients can distinguish leaves from deliberately
bounded rows without reconstructing containment. Root pagination uses the
ordinary page fields; child collections are independently capped by the server.

Graph pages are revision-scoped induced subgraphs. `root_id` and `depth` first
select a deterministic neighborhood, then the opaque `graph-v1` token pages its
sorted node IDs. Edges are emitted only when both endpoints occur on the same
page; consumers must not infer that omitted cross-page edges do not exist.
Tokens become invalid after revision changes, and offsets beyond the selected
neighborhood return a structured `invalid_input` error.

The client may send `$/cancelRequest` with the original string or integer request ID. Cancellation is best effort: a response that won the race remains valid; otherwise the server returns `request_cancelled`. Progress notifications use `$/progress` and are enabled only when negotiated.

The server reads transport frames concurrently with ordered request execution. A bounded 64-request queue applies backpressure while preserving mutation and event order. Cancellation notifications bypass that queue into a bounded registry, suppress queued work, and are checked during search plus before every read response; the server therefore advertises `cancellation: true`. A response that was already written still wins the race, so clients must also ignore stale query or revision responses.

Execution remains ordered rather than running semantic reads concurrently against a changing model. Refresh, shutdown, and their events cannot overtake earlier requests. Shutdown waits for preceding work (or its cancellation response), replies, then accepts `exit` and terminates the reader cleanly.

Shutdown is two phase: the client requests `shutdown`, waits for its response, then sends the `exit` notification and closes stdin. An `exit` received before shutdown emits a `session/diagnostics` event with code `exit_before_shutdown` and the server continues serving; requests other than `exit` after shutdown receive `invalid_request`. The production entry point is `elements-rust session`; its stdout contains frames only.

## Typed surface

Version 1.0 defines hierarchy, node, graph neighborhood/path, search, available filters, cycles, hotspots, layers, impact, policy violations, reconciliation, provenance, and refresh requests. Events cover initialization/progress, model and freshness changes, diagnostics, reconciliation and policy changes, and refresh completion. Every failure is a JSON-RPC error with stable numeric `code`, a human-readable `message`, and optional structured `data` containing a stable `kind`, `retryable`, and optional `details`.
