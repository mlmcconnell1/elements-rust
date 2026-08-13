//! Versioned evidence contract for intent-to-scaffold coverage.
//!
//! This contract deliberately keeps normative intent, observed correspondence,
//! and aggregate observation completeness separate.  The core evaluator may
//! derive a report from these values, but the report never changes
//! reconciliation state or command policy.

use serde::{Deserialize, Serialize};

use crate::{ContentWitness, CoverageState, SnapshotWitness, V6Identity};

/// Version of the bounded intent/scaffold coverage report.
pub const INTENT_SCAFFOLD_COVERAGE_SCHEMA_VERSION: &str = "elements.intent_scaffold_coverage/1.0";
/// Version of the nested containment-shape advisory projection.
pub const INTENT_SCAFFOLD_CONTAINMENT_SHAPE_SCHEMA_VERSION: &str =
    "elements.intent_scaffold_containment_shape/2.0";
/// Maximum root-relative details embedded in the always-on workflow envelope.
pub const INTENT_SCAFFOLD_CONTAINMENT_SHAPE_MAX_FINDINGS: u32 = 8;
/// Maximum findings retained by the default evaluator.
pub const INTENT_SCAFFOLD_COVERAGE_MAX_FINDINGS: u32 = 128;

fn default_max_findings() -> u32 {
    INTENT_SCAFFOLD_COVERAGE_MAX_FINDINGS
}

/// Aggregate outcome of the advisory coverage evaluator.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IntentScaffoldCoverageStatus {
    Covered,
    IntentNeedsAttention,
    ScaffoldNeedsAttention,
    BothNeedAttention,
    Indeterminate,
}

/// What an accepted intent expects from the broad scaffold view.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IntentScaffoldExpectation {
    /// The intent expects a direct broad-unit correspondence.
    Direct,
    /// The intent may be realized by one or more broad units together.
    Aggregate,
    /// The intent is intentionally conceptual and needs no direct unit.
    Abstract,
    /// The accepted record explicitly excludes scaffold realization.
    Excluded,
}

/// Applicability is carried independently from lifecycle acceptance.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IntentScaffoldApplicability {
    Applicable,
    NotApplicable,
    Indeterminate,
}

/// State of a correspondence witness used by this evaluator.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IntentScaffoldEvidenceState {
    Current,
    Stale,
    Partial,
    Indeterminate,
    Conflicting,
    Absent,
}

/// Completeness of the selected broad-unit population.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IntentScaffoldObservationState {
    Complete,
    Partial,
    Indeterminate,
    Stale,
    Conflicting,
    NotObserved,
}

/// Coarse confidence that a report's missing/covered conclusions are usable.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IntentScaffoldEvidenceConfidence {
    High,
    Medium,
    Low,
    Unknown,
}

/// Stable next-action vocabulary for agents and transports.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IntentScaffoldNextAction {
    None,
    InspectIntent,
    InspectScaffold,
    InspectBoth,
    RefreshEvidence,
}

/// Reserved policy vocabulary for a future caller-owned adapter.
///
/// The evaluator never consumes this value. Current integrations deliberately
/// project every variant as advisory, so warning/strict behavior cannot be
/// enabled accidentally by changing evidence evaluation.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IntentScaffoldCoveragePolicy {
    Advisory,
    Warn,
    Strict,
}

/// Stable machine-readable reason for one bounded finding.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IntentScaffoldCoverageReason {
    IntentLacksScaffoldCorrespondence,
    ScaffoldUnitLacksIntentCoverage,
    IntentCorrespondenceStale,
    IntentCorrespondenceIndeterminate,
    ScaffoldObservationIncomplete,
}

/// Advisory comparison of the retained intent hierarchy with observed source
/// containment.  This is deliberately separate from coverage status: a
/// physical file or directory layer may be omitted from intent without being
/// a conformance violation.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IntentScaffoldContainmentShapeStatus {
    Matched,
    ExtraScaffoldDepth,
    ShallowerScaffoldDepth,
    Unmatched,
    Indeterminate,
    NotEvaluated,
}

/// Whether the repository-scoped intent root can be compared with exactly one
/// current observed scaffold codebase root.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IntentScaffoldRootBindingStatus {
    Bound,
    RootlessIntent,
    MultipleIntentRoots,
    InvalidIntentSet,
    MissingObservedRoot,
    AmbiguousObservedRoot,
    StaleObservedRoot,
    IncompleteObservedEvidence,
    IndeterminateApplicability,
    NotApplicable,
    UnsupportedObservedRoot,
}

/// Explicit, versioned normalization applied to raw root-relative paths.
///
/// Identity v1 deliberately removes no package, directory, or language layer.
/// New languages therefore cannot change the interpretation of existing paths.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IntentScaffoldDepthNormalizationPolicy {
    IdentityV1,
}

/// One bounded advisory containment-depth comparison.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IntentScaffoldContainmentShapeFinding {
    pub status: IntentScaffoldContainmentShapeStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent_id: Option<V6Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent_revision_id: Option<V6Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scaffold_unit_id: Option<V6Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_element_id: Option<V6Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent_root_id: Option<V6Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent_root_revision_id: Option<V6Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_root_id: Option<V6Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_root_revision_id: Option<V6Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_intent_depth: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_observed_depth: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub normalized_intent_depth: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub normalized_observed_depth: Option<u32>,
    /// Unmodified accepted containment path from the intent codebase root.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub raw_intent_path: Vec<V6Identity>,
    /// Unmodified witnessed `source_contains` path from the scaffold codebase.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub raw_observed_path: Vec<V6Identity>,
    /// Path after applying the report's explicit normalization policy.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub normalized_intent_path: Vec<V6Identity>,
    /// Path after applying the report's explicit normalization policy.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub normalized_observed_path: Vec<V6Identity>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_witnesses: Vec<ContentWitness>,
    pub rationale: V6Identity,
}

/// Bounded advisory aggregate for intent/scaffold containment shape.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IntentScaffoldContainmentShapeReport {
    pub schema_version: String,
    pub status: IntentScaffoldContainmentShapeStatus,
    pub root_binding_status: IntentScaffoldRootBindingStatus,
    pub normalization_policy: IntentScaffoldDepthNormalizationPolicy,
    pub evaluated_count: u32,
    pub unbound_count: u32,
    pub matched_count: u32,
    pub extra_scaffold_depth_count: u32,
    pub shallower_scaffold_depth_count: u32,
    pub unmatched_count: u32,
    pub indeterminate_count: u32,
    pub findings: Vec<IntentScaffoldContainmentShapeFinding>,
    pub omitted_finding_count: u32,
}

/// One accepted current intent head supplied to the evaluator.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptedIntentCoverage {
    pub intent_id: V6Identity,
    pub intent_revision_id: V6Identity,
    pub intent_content_witness: ContentWitness,
    pub expectation: IntentScaffoldExpectation,
    pub applicability: IntentScaffoldApplicability,
    /// Attributable rationale for abstract/excluded expectations.
    pub rationale: V6Identity,
}

/// A stable broad architectural unit selected from source observations.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ScaffoldCoverageUnit {
    pub unit_id: V6Identity,
    pub kind: V6Identity,
    pub path: V6Identity,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub observed_revision_ids: Vec<V6Identity>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub observed_content_witnesses: Vec<ContentWitness>,
}

/// Explicitly excluded scaffold population, without mutating observations.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ScaffoldCoverageExclusion {
    pub unit_id: V6Identity,
    pub rationale: V6Identity,
}

/// Retained correspondence evidence between accepted intent and broad units.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IntentScaffoldCorrespondenceEvidence {
    pub correspondence_revision_id: V6Identity,
    pub intent_revision_id: V6Identity,
    pub state: IntentScaffoldEvidenceState,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scaffold_unit_ids: Vec<V6Identity>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub observed_revision_ids: Vec<V6Identity>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_witnesses: Vec<ContentWitness>,
}

/// Aggregate completeness claim for the selected broad-unit population.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IntentScaffoldObservationCoverage {
    pub state: IntentScaffoldObservationState,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub coverage_revision_ids: Vec<V6Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<SnapshotWitness>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_witnesses: Vec<ContentWitness>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limitations: Option<String>,
}

/// Scaffold-side evidence exposed by a deterministic refresh/check.
///
/// This is intentionally not an `ObservationCoverageRecord`: relationship
/// coverage and intent/scaffold population coverage have different subjects
/// and must not be interpreted interchangeably.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ScaffoldCoverageEvidence {
    pub units: Vec<ScaffoldCoverageUnit>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclusions: Vec<ScaffoldCoverageExclusion>,
    pub observation_coverage: IntentScaffoldObservationCoverage,
}

/// Distinct evaluator inputs.  None of these fields are inferred from names
/// or paths by the schema layer.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IntentScaffoldCoverageInput {
    pub accepted_intents: Vec<AcceptedIntentCoverage>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub correspondences: Vec<IntentScaffoldCorrespondenceEvidence>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scaffold_units: Vec<ScaffoldCoverageUnit>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclusions: Vec<ScaffoldCoverageExclusion>,
    pub observation_coverage: IntentScaffoldObservationCoverage,
    #[serde(default = "default_max_findings")]
    pub max_findings: u32,
}

/// One bounded, evidence-carrying advisory finding.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IntentScaffoldCoverageFinding {
    pub reason: IntentScaffoldCoverageReason,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent_id: Option<V6Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent_revision_id: Option<V6Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scaffold_unit_id: Option<V6Identity>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub correspondence_revision_ids: Vec<V6Identity>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub observed_revision_ids: Vec<V6Identity>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_witnesses: Vec<ContentWitness>,
}

/// Versioned aggregate result.  Policy and exit behavior are intentionally
/// absent: this is evidence and an advisory summary only.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IntentScaffoldCoverageReport {
    pub schema_version: String,
    pub record_type: String,
    pub status: IntentScaffoldCoverageStatus,
    pub evidence_confidence: IntentScaffoldEvidenceConfidence,
    pub next_action: IntentScaffoldNextAction,
    pub accepted_intent_count: u32,
    pub realizable_intent_count: u32,
    pub covered_intent_count: u32,
    pub scaffold_unit_count: u32,
    pub covered_scaffold_unit_count: u32,
    pub intent_gap_count: u32,
    pub scaffold_gap_count: u32,
    pub indeterminate_count: u32,
    pub findings: Vec<IntentScaffoldCoverageFinding>,
    pub omitted_finding_count: u32,
    pub observation_state: IntentScaffoldObservationState,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub coverage_revision_ids: Vec<V6Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<SnapshotWitness>,
    /// Optional advisory comparison of intent and observed containment shape.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub containment_shape: Option<IntentScaffoldContainmentShapeReport>,
}

/// Convert the legacy coverage state only where its meaning is exact enough.
/// Relationship coverage remains a separate record family; this helper is for
/// callers selecting an aggregate complete/not-complete observation claim.
#[must_use]
pub const fn observation_state_from_coverage(
    state: CoverageState,
) -> IntentScaffoldObservationState {
    match state {
        CoverageState::Complete => IntentScaffoldObservationState::Complete,
        CoverageState::Partial => IntentScaffoldObservationState::Partial,
        CoverageState::Indeterminate => IntentScaffoldObservationState::Indeterminate,
        CoverageState::NotObserved | CoverageState::NotApplicable => {
            IntentScaffoldObservationState::NotObserved
        }
    }
}
