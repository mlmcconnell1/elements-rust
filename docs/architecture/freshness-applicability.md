# Freshness and applicability

Rust owns both decisions. Freshness answers whether an artifact reflects its
inputs; applicability answers whether it is meaningful for the active model and
intent context. Consumers must not collapse the two axes into a boolean.

`elements_app::freshness::assess` returns ordered artifact assessments for scaffold,
intent, annotations, policy results, architecture assessments, and requested derived outputs.
Every non-current state includes stable reason codes and refresh-action codes;
messages and commands are display aids, not machine identity.

- Scaffold freshness uses repository input timestamps.
- Annotation applicability is based on canonical element resolution. Analysis
  timestamps provide freshness evidence; absent timestamps produce `unknown`.
- Intent applicability uses repository, branch, profile, and environment rules.
- Policy results inherit scaffold/intent validity and applicability.
- Architecture assessments apply only where referenced canonical Elements still exist.
- Derived outputs are stale when an input is newer or an upstream artifact is
  stale/invalid.

Missing optional artifacts are explicit `missing` assessments with creation or
regeneration actions. Invalid artifacts are never treated as empty inputs.
The default architecture-assessment artifact is
`.elements/elements.assessments.jsonl`; `elements-rust enrich freshness
--assessments <path>` selects an explicit read-only input.
