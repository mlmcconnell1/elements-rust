# Type-use query contract

The shared query reports source evidence for one exact Elements type ID. The
core data types are defined in `crates/elements-core/src/type_uses/mod.rs`;
the query response schema is `elements.type-uses/1.0`.

## Query

The public CLI shape is:

```text
elr type-uses <ID> [--repo PATH] [--limit N]
```

When `--repo` is omitted, elr discovers the scaffold from the current directory
and its ancestors. `--limit` ranges from 1 through 1000 and defaults to 100.
Each query considers all four roles, `accepts`, `returns`, `stores`, and
`constructs`. The query is read-only. It requires the exact requested ID
to be registered and present in a fresh scaffold. Invalid or absent IDs are
errors; stale source is rejected rather than reported as an empty result.

## Evidence

The shared `Site` fields are exactly:

| Field | Meaning |
| --- | --- |
| `path` | Repository-relative source path. |
| `line`, `column` | One-based source line and UTF-8 byte column. |
| `owner` | Enclosing declaration or expression owner as identified by the language callback. |
| `role` | `accepts`, `returns`, `stores`, or `constructs`. |
| `syntax` | Syntax form recognized by the callback. |
| `written` | Type spelling present in source. |
| `confirmed` | Whether the written candidate resolves to the requested exact type. |
| `reason` | Optional explanation for an unresolved candidate. |

Confirmed sites are grouped by package and role. Unresolved candidate sites
are returned separately and do not count as confirmed matches. Groups have
`package`, `role`, and `sites` fields. A site is not promoted to confirmed on
the basis of a matching name alone.

## Response

The response schema is `elements.type-uses/1.0` and contains:

| Field | Meaning |
| --- | --- |
| `schema_version` | `elements.type-uses/1.0`. |
| `target_id` | The exact registered ID queried. |
| `language` | Language associated with the query result. |
| `source_witness` | Content witness for the fresh source snapshot used. |
| `coverage` | Syntax covered by the selected language analyzer. |
| `groups` | Array of `{package, role, sites}` groups containing confirmed sites. |
| `unresolved` | Candidate sites that could not be confirmed as this exact type. |
| `limits` | Language coverage diagnostics that qualify the evidence. |
| `omitted_limits` | Number of additional distinct coverage diagnostics beyond the requested limit. |
| `total_sites` | Total distinct confirmed and unresolved sites before bounding. |
| `truncated` | Whether the requested limit omitted any sites. |

The limit applies across both collections. Sites are selected in path, line,
and column order before grouping. An empty result means no site was found
in the supported syntax of the selected files. Check `limits` for coverage
diagnostics and `unresolved` for candidates without a unique identity.

## Language support

Language extraction is supplied through registered callbacks. Each callback
recognizes source syntax and returns shared `Site` evidence plus language
coverage diagnostics. Each callback resolves lexical names against the supplied
registered type anchors. The shared query owns anchor validation, grouping,
limits, and response serialization; adding a language registers a callback
and does not require a language-specific CLI option or response schema.

Support is determined by callbacks registered in the running build. A
type in a language without a callback produces an unsupported-anchor error.
Additional languages and syntax forms are future extensions. Callback
coverage remains explicit so unsupported syntax and unresolved candidates do
not become false confirmed matches.

The source witness includes selected Go module manifests and Rust package
manifests. Editing a manifest can change which declaration an import names.
Run `elr scaffold` after such an edit, just as after editing a source file.

For version 1.0, all three snippets below can yield a `constructs` site
when the written name resolves to the queried ID:

| Source | What the evidence establishes |
| --- | --- |
| Rust `models::Receipt { id }` | A struct literal names the type. |
| Go `billing.Receipt{ID: id}` | A composite literal names the type through its package. |
| Python `BillingReceipt(id)` | The callee resolves syntactically to the imported class. |

A function returning an existing receipt can have a `returns` site without
a construction site. Rust resolves explicit local Cargo path dependencies
and reports conditional syntax separately. Go uses the nearest witnessed
`go.mod` and the declared package name. Missing module context leaves
package identity uncertain, and build tags appear as a coverage limit.
Python follows explicit imports and lexical bindings. String annotations,
dynamic imports and unannotated value flow have limited coverage.
C/C++ and Swift are prospective extensions.
