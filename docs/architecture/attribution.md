# Architecture mutation attribution

Convenience architecture mutation commands (`approve`, `apply`,
`batch-approve`, `batch-apply`, review-packet decisions/applications, and
correspondence decisions/applications) resolve an actor explicitly. They
never use Git configuration, the current user, or a filesystem path as an
identity.

The precedence is applied independently to each value:

1. command-line `--actor`, `--decided-at`, or `--applied-at`;
2. `ELEMENTS_ACTOR`, `ELEMENTS_DECIDED_AT`, or `ELEMENTS_APPLIED_AT`;
3. the JSON file named by `ELEMENTS_ATTRIBUTION_CONFIG`;
4. repository `.elements/elements.attribution.json`;
5. user `$XDG_CONFIG_HOME/elements-rust/attribution.json`, or
   `$HOME/.config/elements-rust/attribution.json`.

The optional JSON configuration accepts only these fields:

```json
{
  "actor": "user:architect",
  "decided_at": "2026-08-09T12:00:00Z",
  "applied_at": "2026-08-09T12:01:00Z",
  "require_explicit_times": false
}
```

Absent timestamps are generated as canonical UTC whole-second values unless
`require_explicit_times` is true. `ELEMENTS_REQUIRE_EXPLICIT_TIMES=true` or
`1` enables that policy for controlled environments. Caller-supplied times
always win, which keeps fixtures and reproducible automation deterministic.

The strict `--input`/`--stdin` JSON contracts remain expert routes: their
actor, reason, and timestamps are decoded from the request and are not replaced
by configuration. Decision reason is never resolved from configuration and
must remain explicit on convenience approval commands.

When actor attribution is absent or configuration is malformed, the command
returns the normal typed `invalid_input` error with attribution field/source
details and an actionable configuration hint. Successful convenience receipts
include the resolved actor; canonical architecture decision and application
receipts retain it in their signed audit fields.
