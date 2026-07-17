# Semantic annotation tags

Semantic tags describe what a node does independently of where it sits in the
architectural layer model. Annotation authors should use one of four stable
namespaces:

- `capability:<name>` for user- or system-visible behavior, such as
  `capability:reconciliation` or `capability:scaffold`;
- `role:<name>` for the node's structural responsibility, such as
  `role:public_entrypoint` or `role:semantic_overlay`;
- `boundary:<name>` for a protocol, persistence, process, or adapter boundary,
  such as `boundary:jsonl` or `boundary:session_protocol`;
- `concern:<name>` for a cross-cutting quality or policy, such as
  `concern:stable_identity` or `concern:source_freshness`.

Names use lower-case ASCII words separated by `-`, `_`, `.`, or `/`. Tags are
exact identifiers: do not introduce spelling variants or encode architectural
layers as tags. Existing deterministic unnamespaced tags such as `test` and
`generated` remain valid scaffold facts, but new semantic annotation tags
should always use a namespace above.

Tag conservatively. Add a tag only when the source, public contract, or a clear
architectural responsibility supports it. Prefer a few durable tags over a
complete-looking taxonomy, and do not use tags for speculative call behavior,
temporary work state, ownership, or prose keywords.

Annotation tags are merged with scaffold tags in robot node and search
projections. Structural package, module, and crate-target projections inherit
the union of child annotation tags only when they do not define tags directly;
the projection reports direct or inherited tag provenance and inheritance
paths. Repeated `--tag` filters are conjunctive, while text search also matches
tag values.
