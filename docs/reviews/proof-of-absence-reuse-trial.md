# Proof-of-absence reuse trial

Status: completed discovery trial for
`elements-rust-validate-advanced-elements-workflows-b37.2`.

Trial date: 2026-08-01. Extractor: `elements.source-extractors` 0.1.6.

## Authority and decision

This trial characterizes what the current scaffold can observe after a
brownfield removal. It does not turn missing paths or records into negative
intent, accepted architecture, Goal evidence, Goal fulfillment, or Bead state.
Goals remains authoritative for desired behavior and negative intent. The
trial repository had no `.goals` workspace, so no Goal assessment was made.

The current coverage is adequate for conservative source-structure delta
observation, but not for proof of exhaustive absence. No generalized coverage
initiative or exhaustive flag is warranted. The smallest useful follow-up, if
a product workflow later requires stronger proof, is a plane-specific adapter
over an existing authoritative tool (for example Cargo metadata for build
membership), with its exact workspace, target, feature, platform, and
generated-source limits retained in each coverage record.

## Method and witnesses

The foundation was a clean shared clone of `main` at the trial's starting
commit. Its checked-in `.elements` state was explicitly refreshed before any
source change, then copied byte-for-byte as the baseline. The live working
tree was not used as the mutation target.

Targets were explicit:

- retain the root Cargo workspace and all files other than the named targets;
- replace `crates/elements-cli/src/main.rs` with the same bytes at
  `crates/elements-cli/src/renamed_main.rs`;
- remove `crates/elements-core/src/lib.rs` from repository scope; and
- remove `docs/releases.md` from repository scope as an unsupported-file
  control.

No file was deleted. Removed files were moved to an archive outside the trial
repository. After the moves, `scaffold --repo <trial-repo>` and conventional
`reconcile --repo <trial-repo>` were run against the same clone.

| Artifact | Baseline SHA-256 | Post-removal SHA-256 |
| --- | --- | --- |
| CCSM scaffold | `c2d87a1db510bac745d9834af37980c6d84e852735e57c275529b87764f46505` | `69090c74d9e30f9912035294e9812551d268fc29edbe93bf835e52dff2752595` |
| Native observations | `09f7b85e76ac16e3267864bfb9a8730b577326f0a621854062f3ac83cd2a207a` | `bce6d68fdd06c71c3ed76666d9cb4d2a1f9786a1fcb0d16e0d30201fd7e2a54a` |

Native observations changed from 14,578 records (6,790 observed Elements,
7,755 relationships, 12 coverage records) to 14,641 records (6,871 observed
Elements, 7,737 relationships, 12 coverage records). The element increase is
expected for a large rename: persistent identities and historical locators are
retained while declarations are re-extracted at the new path. Exact path
search found 1,009 baseline occurrences of `main.rs`, zero afterward, and the
same 1,009 occurrences for `renamed_main.rs` afterward. The removed Rust
`lib.rs` changed from 22 occurrences to zero. The Markdown control was absent
from both scaffolds, demonstrating that missing output alone cannot establish
whether it was removed.

Post-removal reconciliation reported current snapshot
`snapshot:55079e5633edd6a06d430461ccfc9c4a9c4f3e6c1f797ea8a7a5ca487fd90893`.
It retained 137 projections; the bounded first page returned 32, all
`indeterminate` with `endpoint.no_current_counterpart`. Current inputs did not
convert incomplete correspondence or coverage into satisfaction or violation.

## Coverage matrix

All rows apply to repository scope
`repository:el:codebase-root-9twhpmmhd6tm` at the witnessed post-removal
snapshot. The analyzer and version are
`elements.source-extractors` 0.1.6 throughout.

| Target assertion | Plane and relationship | Observed inputs | Declared coverage and limitation | Conclusion | Absence provable? |
| --- | --- | --- | --- | --- | --- |
| Old CLI source path no longer participates in source containment | source; `elements.core/source_contains` | old path dropped from 1,009 to 0 records; replacement appeared 1,009 times | `partial`; selected source/package inputs and deterministic ancestor directories only; excludes complete filesystem, generated source, symlinks, and build coverage | Strong evidence that this extractor no longer observes the old path in its selected source scope; rename history remains in the registry | No, not exhaustive filesystem or build absence |
| Removed core file no longer declares selected Rust elements | source; `elements.core/lexically_declares` | exact path dropped from 22 to 0 records | `partial`; only selected addressable declarations are promoted | Strong evidence that selected declarations from that path are no longer observed | No, lower-level syntax and unsupported inputs remain open |
| Removed core file has no remaining dependency edges | dependency; `elements.core/depends_on` and `exports` | refreshed relationship set decreased by 18 overall; exact removed path disappeared | `depends_on` is `partial` (syntactically resolved imports and conservative `implements` only); `exports` is `not_observed` | Observed dependency edges changed, but dynamic dispatch, calls, types, and exports cannot be excluded | No |
| Removed core file is not included in a build or artifact | build; `included_in_build`, `compiled_into`, `generated_from` | source scaffold plus unchanged Cargo text in the clone; no Cargo/build invocation is an Elements input | all three are `not_observed`; source extractors disclaim build and artifact completeness | Unknown; source absence is not build/artifact evidence | No |
| Removed code cannot instantiate at runtime | runtime; `instantiates` | no runtime trace or compiler analysis | `not_observed`; runtime completeness disclaimed | Unknown | No |
| Removed code is not deployed | deployment; `provisions` | no deployment manifest analyzer or environment inventory | `not_observed`; deployment completeness disclaimed | Unknown | No |
| Removed code has no owner | ownership; `owned_by` | no CODEOWNERS or provider ownership input | `not_observed`; ownership completeness disclaimed | Unknown | No |
| Markdown release document is absent | source/file scope control | zero baseline and zero post-removal scaffold occurrences despite a witnessed external move | no coverage record claims complete repository filesystem traversal | The analyzer cannot distinguish retained from removed for this unsupported target | No |

`defines` and `semantic_member_of` are also `not_observed`, so no semantic-plane
absence is inferred from declaration or path changes.

## Bounded follow-up criteria

No implementation bead is created from this trial. If a concrete consumer
later needs stronger proof, its request should name one relationship plane and
one authoritative standard input:

- build membership: Cargo metadata/build-plan evidence scoped by workspace,
  package, target, features, platform, and toolchain;
- artifact contents: compiler/linker output inspection scoped to one exact
  artifact witness;
- runtime instantiation: an explicit trace or static analyzer with a declared
  dispatch and configuration boundary;
- deployment: the repository's actual deployment manifest/tool schema; or
- ownership: CODEOWNERS or the repository's authoritative ownership provider.

Such an analyzer may report complete only for its exact bounded input and
relationship type. It must not imply completeness in another plane, infer
behavioral removal, or synthesize Goal negative intent. Documentation and
templates are sufficient until a real workflow supplies that narrower need.
