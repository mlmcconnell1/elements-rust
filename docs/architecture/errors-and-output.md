# Errors and output conventions

The Rust engine has one error identity across its CLI and future session
transport. Architectural services return typed domain failures; transport
adapters convert those failures into a stable machine contract.

## Machine error contract

Every externally visible error has independent fields:

- `kind`: stable snake-case category such as `not_found` or `stale_state`;
- `code`: stable numeric identifier (`10001` through `10500` initially);
- `message`: changeable explanatory prose for people;
- `recoverable`: whether retry or a user action can reasonably recover;
- `details`: structured context such as a node ID, path, or model revision.

Clients branch on `kind`, `code`, and structured details. They must never parse
`message`. Adding detail keys is backward-compatible. Existing meanings of a
kind or code must not change; a materially different condition receives a new
identity.

Initial identities are:

| Kind | Code | Meaning |
| --- | ---: | --- |
| `invalid_input` | 10001 | Input or request is invalid |
| `not_found` | 10002 | A requested resource does not exist |
| `conflict` | 10003 | State conflicts with the requested operation |
| `stale_state` | 10004 | The request targets an obsolete model revision |
| `internal` | 10500 | An unexpected engine failure occurred |

Transport-specific envelopes may wrap this value, but must preserve every
field. Internal errors should avoid exposing sensitive implementation details.

## Process and stream contract

For compatibility with the current Go command surface, successful commands
exit `0` and every command failure exits `1`. Rich failure identity belongs in
the machine error, not in an expanding set of process statuses.

Robot and other machine modes own stdout completely: stdout contains only the
documented JSON, JSONL, TOON, or protocol frames. Diagnostics, progress, and
logs go to stderr. Session mode is stricter: stdout contains protocol frames
only for the lifetime of the process. Libraries do not print directly; CLI and
session adapters receive explicit output writers.

Direct CLI commands use canonical JSON by default. The structural read family
(`summary`, `node`, `search`, `graph`, `cycles`, and `layers`) additionally
offers `--format json|toon`; `json` is the default and TOON is presentation
only. Other direct commands have one JSON machine-output convention and do not
accept redundant `--json` or `--format` switches. The supported installed
executables `elements-rust` and `elr` are aliases with identical behavior.

Tests should capture stdout and stderr independently and verify that errors or
logging cannot corrupt successful machine output.

## Logging and context

Application boundaries add operation and resource context when converting
lower-level failures; library layers return typed errors and do not print.
When structured logging is introduced, libraries may emit `tracing` spans and
events but must never install a global subscriber. The CLI or session process
owns subscriber configuration, writes its human-readable subscriber to stderr,
and defaults machine modes to no informational logging. Secrets, complete file
contents, and annotation bodies must not be attached to spans.

Session request failures use the same `MachineError` fields inside the session
response envelope. A failed request does not terminate the process unless the
transport itself is unusable. Fatal transport diagnostics go to stderr; when a
valid protocol stream remains available, the server also sends a final typed
error event before closing it.
