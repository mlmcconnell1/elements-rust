//! Additive Specification 8 contracts for working intent and live correspondence.
//!
//! The v8 types deliberately do not reuse the v6/v7 lifecycle gates.  They are
//! read-side contracts: a working record can be composed and evaluated without
//! becoming accepted authority.

use std::{collections::BTreeMap, fmt};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{
    ApplicabilityContext, ContentWitness, PlannedCorrespondenceTransition, ProjectId,
    SnapshotWitness, V6Identity,
};

pub const V8_SYSTEM_SPEC_VERSION: &str = "8.0";
pub const V8_INTENT_ELEMENT_SCHEMA_VERSION: &str = "elements.intent-element/8.0";
pub const V8_INTENT_VIEW_SCHEMA_VERSION: &str = "elements.intent-view/8.0";
pub const V8_PLANNED_CORRESPONDENCE_SCHEMA_VERSION: &str = "elements.planned-correspondence/2.0";
pub const V8_CORRESPONDENCE_RESULT_SCHEMA_VERSION: &str = "elements.correspondence-result/8.0";
pub const V8_LEGACY_PROJECTION_SCHEMA_VERSION: &str =
    "elements.correspondence-result/v7-projection/1.0";
pub const V8_SCHEMA_MANIFEST_VERSION: &str = "elements.schema-manifest/8.0";

pub const MAX_V8_ELEMENTS: usize = 4_096;
pub const MAX_V8_SOURCES: usize = 128;
pub const MAX_V8_CONFLICTS: usize = 512;
pub const MAX_V8_CANDIDATES: usize = 128;
pub const MAX_V8_SCOPES: usize = 128;
pub const MAX_V8_SELECTOR_VALUES: usize = 128;
pub const MAX_V8_STRING_BYTES: usize = 16 * 1024;
pub const MAX_V8_ROOTS: usize = MAX_V8_ELEMENTS;
pub const MAX_V8_SOURCE_IDS: usize = MAX_V8_SCOPES;
pub const MAX_V8_EXTENSIONS: usize = MAX_V8_SCOPES;
pub const MAX_V8_INPUT_WITNESSES: usize = MAX_V8_SCOPES;
pub const MAX_V8_DIAGNOSTICS: usize = 1;

/// Lifecycle is a selection/presentation property, never resolver eligibility.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkingIntentLifecycle {
    Working,
    Proposed,
    Accepted,
    Superseded,
    Retired,
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IntentVersionMode {
    Current,
    Pinned,
}

/// Current selection or an exact reproducible version.  A pinned version must
/// carry both an identity and a witness; validation enforces that invariant.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum IntentVersionSelection {
    Current,
    Pinned {
        revision_id: V6Identity,
        witness: ContentWitness,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        object_id: Option<V6Identity>,
    },
}

impl IntentVersionSelection {
    #[must_use]
    pub const fn mode(&self) -> IntentVersionMode {
        match self {
            Self::Current => IntentVersionMode::Current,
            Self::Pinned { .. } => IntentVersionMode::Pinned,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IntentViewSourceKind {
    Working,
    Accepted,
    Imported,
    Historical,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RootOrigin {
    Explicit,
    Virtual,
    Inferred,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IntentScope {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub element_ids: Vec<V6Identity>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub path_patterns: Vec<V6Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository: Option<V6Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<ProjectId>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct V8Selector {
    /// Exact observed element identities. These are conjunctive with every
    /// other populated selector dimension and are intentionally distinct from
    /// the mutable intent element identity.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub element_ids: Vec<V6Identity>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub element_kinds: Vec<V6Identity>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub path_patterns: Vec<V6Identity>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub languages: Vec<V6Identity>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<V6Identity>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct V8IntentElement {
    pub schema_version: String,
    pub record_type: String,
    pub intent_element_id: V6Identity,
    pub revision_id: V6Identity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_witness: Option<ContentWitness>,
    pub lifecycle: WorkingIntentLifecycle,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<ProjectId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<V6Identity>,
    #[serde(default)]
    pub explicit_root: bool,
    pub kind: V6Identity,
    /// Optional source kind used for correspondence. `kind` remains the
    /// architectural classification and is never normalized into a source
    /// kind by stripping a namespace prefix.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_kind: Option<V6Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_relative_path: Option<V6Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<V6Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selector: Option<V8Selector>,
    #[serde(default)]
    pub scope: IntentScope,
    #[serde(default)]
    pub tombstone: bool,
    #[serde(default)]
    pub content: Value,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub recorded_at: String,
    #[serde(flatten)]
    pub extensions: BTreeMap<String, Value>,
}

/// Return the explicit observed kind requested by an authored intent element.
#[must_use]
pub fn v8_intent_observed_kind(element: &V8IntentElement) -> Option<V6Identity> {
    element.observed_kind.clone()
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IntentViewSource {
    pub source_id: V6Identity,
    pub kind: IntentViewSourceKind,
    /// Lower values are earlier bases; higher values are later overlays.
    pub precedence: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<IntentVersionSelection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lifecycle: Option<WorkingIntentLifecycle>,
    #[serde(default)]
    pub elements: Vec<V8IntentElement>,
    #[serde(default)]
    pub scope: IntentScope,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IntentViewConflictKind {
    DuplicateIdentity,
    ConflictingPins,
    InvalidOverlay,
    ScopeMismatch,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IntentViewConflict {
    pub kind: IntentViewConflictKind,
    pub identity: V6Identity,
    pub source_ids: Vec<V6Identity>,
    pub message: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct V8ViewRoot {
    pub root_id: V6Identity,
    pub origin: RootOrigin,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub element_id: Option<V6Identity>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct V8ViewTruncation {
    pub truncated: bool,
    pub returned: usize,
    pub total: usize,
}

/// Wire representation of one selected effective view.  The core compositor
/// returns the equivalent typed projection and computes the witness without
/// persisting this record.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct V8IntentView {
    pub schema_version: String,
    pub view_id: V6Identity,
    pub sources: Vec<IntentViewSource>,
    pub elements: Vec<V8IntentElement>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflicts: Vec<IntentViewConflict>,
    pub roots: Vec<V8ViewRoot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<IntentScope>,
    pub view_witness: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub truncation: Option<V8ViewTruncation>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum V8Cardinality {
    #[default]
    One,
    OneOrMore,
    ZeroOrOne,
    Any,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct V8MatchExpectation {
    pub element_kind: V6Identity,
    pub repo_relative_path: Option<V6Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<V6Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selector: Option<V8Selector>,
    #[serde(default)]
    pub cardinality: V8Cardinality,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct V8PlannedCorrespondence {
    pub schema_version: String,
    pub record_type: String,
    pub planned_correspondence_id: V6Identity,
    pub intent_element_id: V6Identity,
    pub intent_version: IntentVersionSelection,
    pub applicability: ApplicabilityContext,
    #[serde(rename = "match")]
    pub match_expectation: V8MatchExpectation,
    /// Optional structured transition. Omitted fields in the transition are
    /// unconstrained; advisory text is never promoted into a constraint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transition: Option<PlannedCorrespondenceTransition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advisory: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guardrail_policy: Option<GuardrailPolicy>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum V8Finding {
    Matched,
    Absent,
    NotYetRealized,
    Ambiguous,
    PartiallyRealized,
    Conflicting,
    OutsideScope,
    Unknown,
    Unsupported,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IntentVersionStatus {
    WorkingUnpinned,
    ProposedUnpinned,
    AcceptedUnpinned,
    HistoricalUnpinned,
    WorkingPinned,
    ProposedPinned,
    AcceptedPinned,
    HistoricalPinned,
    Unknown,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationCoverage {
    Complete,
    Partial,
    Stale,
    Missing,
    Conflicting,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum V8Confidence {
    Exact,
    Inferred,
    Ambiguous,
    Indeterminate,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardrailPolicy {
    #[default]
    Informational,
    Advisory,
    Required,
    Blocking,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardrailDecision {
    Allow,
    Advise,
    Require,
    Block,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct V8ObservationEvidence {
    pub coverage: ObservationCoverage,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<SnapshotWitness>,
    /// Compact snapshot identity accepted by the normative example. Full
    /// snapshot witnesses remain available through `snapshot`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_id: Option<V6Identity>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub candidate_ids: Vec<V6Identity>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub candidate_witnesses: Vec<ContentWitness>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<IntentScope>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct V8CorrespondenceCandidate {
    pub element_id: V6Identity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision_id: Option<V6Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_witness: Option<ContentWitness>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_relative_path: Option<V6Identity>,
}

/// Actionable resolver diagnostic. Diagnostics explain an unmet native
/// correspondence constraint without changing the finding or coverage state.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct V8CorrespondenceDiagnostic {
    pub code: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub semantic_kind: Option<V6Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_kind: Option<V6Identity>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct V8Guardrail {
    pub decision: GuardrailDecision,
    #[serde(default)]
    pub policy: GuardrailPolicy,
    /// Stable advertised profile which interpreted the structured policy.
    #[serde(default = "default_guardrail_profile")]
    pub policy_profile: V6Identity,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
    /// Compatibility spelling used by the normative compact example.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<V6Identity>,
}

fn default_guardrail_profile() -> V6Identity {
    V6Identity::new("elements.policy.specification-8.default/1.0")
        .expect("default guardrail profile is valid")
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum V7LegacyFinding {
    Satisfied,
    Missing,
    Ambiguous,
    Indeterminate,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct V8LegacyProjection {
    pub schema_version: String,
    pub state: V7LegacyFinding,
    pub projection: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct V8CorrespondenceResult {
    pub schema_version: String,
    pub intent_element_id: V6Identity,
    pub intent_version_status: IntentVersionStatus,
    pub intent_lifecycle: WorkingIntentLifecycle,
    pub intent_revision_id: V6Identity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent_content_witness: Option<ContentWitness>,
    pub finding: V8Finding,
    pub confidence: V8Confidence,
    pub observation: V8ObservationEvidence,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub candidates: Vec<V8CorrespondenceCandidate>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<V8CorrespondenceDiagnostic>,
    pub guardrail: V8Guardrail,
    #[serde(default)]
    pub candidates_truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub legacy_projection: Option<V8LegacyProjection>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct V8ValidationIssue {
    pub code: &'static str,
    pub field: &'static str,
    pub message: String,
}

impl fmt::Display for V8ValidationIssue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} {}: {}", self.code, self.field, self.message)
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct V8ValidationReport {
    pub issues: Vec<V8ValidationIssue>,
}

impl V8ValidationReport {
    #[must_use]
    pub const fn is_valid(&self) -> bool {
        self.issues.is_empty()
    }
}

fn check_identity(id: &V6Identity, field: &'static str, report: &mut V8ValidationReport) {
    if id.as_str().len() > MAX_V8_STRING_BYTES {
        report.issues.push(V8ValidationIssue {
            code: "v8.bound_exceeded",
            field,
            message: format!("identity exceeds {MAX_V8_STRING_BYTES} bytes"),
        });
    }
}

fn check_project_id(id: &ProjectId, field: &'static str, report: &mut V8ValidationReport) {
    if id.as_str().len() > MAX_V8_STRING_BYTES {
        report.issues.push(V8ValidationIssue {
            code: "v8.bound_exceeded",
            field,
            message: format!("identity exceeds {MAX_V8_STRING_BYTES} bytes"),
        });
    }
}

fn check_text(value: &str, field: &'static str, report: &mut V8ValidationReport) {
    if value.len() > MAX_V8_STRING_BYTES {
        report.issues.push(V8ValidationIssue {
            code: "v8.bound_exceeded",
            field,
            message: format!("text exceeds {MAX_V8_STRING_BYTES} bytes"),
        });
    }
}

fn check_json(value: &Value, field: &'static str, report: &mut V8ValidationReport) {
    if serde_json::to_vec(value).is_ok_and(|bytes| bytes.len() > MAX_V8_STRING_BYTES) {
        report.issues.push(V8ValidationIssue {
            code: "v8.bound_exceeded",
            field,
            message: format!("JSON content exceeds {MAX_V8_STRING_BYTES} bytes"),
        });
    }
}

fn check_repo_relative_path(
    path: &V6Identity,
    field: &'static str,
    report: &mut V8ValidationReport,
) {
    check_identity(path, field, report);
    let value = path.as_str();
    if value.starts_with('/')
        || value.contains('\\')
        || value
            .split('/')
            .any(|segment| segment.is_empty() || matches!(segment, "." | ".."))
    {
        report.issues.push(V8ValidationIssue {
            code: "v8.invalid_scope",
            field,
            message: "path must be normalized and repository-relative".into(),
        });
    }
}

fn check_scope(scope: &IntentScope, report: &mut V8ValidationReport) {
    if scope.element_ids.len() > MAX_V8_SCOPES {
        report.issues.push(V8ValidationIssue {
            code: "v8.bound_exceeded",
            field: "scope.element_ids",
            message: format!("scope exceeds {MAX_V8_SCOPES} entries"),
        });
    }
    if scope.path_patterns.len() > MAX_V8_SCOPES {
        report.issues.push(V8ValidationIssue {
            code: "v8.bound_exceeded",
            field: "scope.path_patterns",
            message: format!("scope exceeds {MAX_V8_SCOPES} entries"),
        });
    }
    for id in &scope.element_ids {
        check_identity(id, "scope.element_ids", report);
    }
    for pattern in &scope.path_patterns {
        check_repo_relative_path(pattern, "scope.path_patterns", report);
    }
    if let Some(repository) = &scope.repository {
        check_identity(repository, "scope.repository", report);
    }
    if let Some(project_id) = &scope.project_id {
        check_project_id(project_id, "scope.project_id", report);
    }
}

fn check_selector(selector: &V8Selector, field: &'static str, report: &mut V8ValidationReport) {
    let values = [
        ("element_ids", &selector.element_ids),
        ("element_kinds", &selector.element_kinds),
        ("path_patterns", &selector.path_patterns),
        ("languages", &selector.languages),
        ("tags", &selector.tags),
    ];
    let count = values.iter().map(|(_, values)| values.len()).sum::<usize>();
    if count > MAX_V8_SELECTOR_VALUES {
        report.issues.push(V8ValidationIssue {
            code: "v8.bound_exceeded",
            field,
            message: format!("selector exceeds {MAX_V8_SELECTOR_VALUES} values"),
        });
    }
    for (dimension, ids) in values {
        for id in ids {
            if dimension == "path_patterns" {
                check_repo_relative_path(id, field, report);
            } else {
                check_identity(id, field, report);
            }
        }
    }
}

fn check_version_selection(
    selection: &IntentVersionSelection,
    field: &'static str,
    report: &mut V8ValidationReport,
) {
    if let IntentVersionSelection::Pinned {
        revision_id,
        object_id,
        ..
    } = selection
    {
        check_identity(revision_id, field, report);
        if let Some(object_id) = object_id {
            check_identity(object_id, field, report);
        }
    }
}

fn check_applicability(applicability: &ApplicabilityContext, report: &mut V8ValidationReport) {
    check_project_id(
        &applicability.project_id,
        "applicability.project_id",
        report,
    );
    for id in [
        applicability.semantic_plane.as_ref(),
        applicability.repository.as_ref(),
        applicability.revision.as_ref(),
        applicability.branch.as_ref(),
        applicability.language.as_ref(),
        applicability.analyzer_id.as_ref(),
        applicability.analyzer_version.as_ref(),
        applicability.build_profile.as_ref(),
        applicability.build_target.as_ref(),
        applicability.environment.as_ref(),
        applicability.deployment_target.as_ref(),
    ]
    .into_iter()
    .flatten()
    {
        check_identity(id, "applicability", report);
    }
    if applicability.scope_element_ids.len() > MAX_V8_SCOPES {
        report.issues.push(V8ValidationIssue {
            code: "v8.bound_exceeded",
            field: "applicability.scope_element_ids",
            message: format!("scope exceeds {MAX_V8_SCOPES} entries"),
        });
    }
    if applicability.scope_path_patterns.len() > MAX_V8_SCOPES {
        report.issues.push(V8ValidationIssue {
            code: "v8.bound_exceeded",
            field: "applicability.scope_path_patterns",
            message: format!("scope exceeds {MAX_V8_SCOPES} entries"),
        });
    }
    for id in &applicability.scope_element_ids {
        check_identity(id, "applicability.scope_element_ids", report);
    }
    for path in &applicability.scope_path_patterns {
        check_repo_relative_path(path, "applicability.scope_path_patterns", report);
    }
    if applicability.build_features.len() > MAX_V8_SELECTOR_VALUES {
        report.issues.push(V8ValidationIssue {
            code: "v8.bound_exceeded",
            field: "applicability.build_features",
            message: format!("build feature count exceeds {MAX_V8_SELECTOR_VALUES}"),
        });
    }
    for feature in &applicability.build_features {
        check_identity(feature, "applicability.build_features", report);
    }
    for value in applicability.extensions.values() {
        check_json(value, "applicability.extensions", report);
    }
    if applicability.extensions.len() > MAX_V8_EXTENSIONS {
        report.issues.push(V8ValidationIssue {
            code: "v8.bound_exceeded",
            field: "applicability.extensions",
            message: format!("extension count exceeds {MAX_V8_EXTENSIONS}"),
        });
    }
    for key in applicability.extensions.keys() {
        check_text(key, "applicability.extensions.key", report);
    }
    if let Some(interval) = &applicability.runtime_interval {
        check_identity(
            &interval.start,
            "applicability.runtime_interval.start",
            report,
        );
        if let Some(end) = &interval.end {
            check_identity(end, "applicability.runtime_interval.end", report);
            if end < &interval.start {
                report.issues.push(V8ValidationIssue {
                    code: "v8.invalid_scope",
                    field: "applicability.runtime_interval.end",
                    message: "runtime interval end must not precede start".into(),
                });
            }
        }
    }
}

fn check_source_match(
    source: &crate::PlannedSourceMatch,
    field: &'static str,
    report: &mut V8ValidationReport,
) {
    check_identity(&source.element_kind, field, report);
    check_repo_relative_path(&source.repo_relative_path, field, report);
    if let Some(language) = &source.language {
        check_identity(language, field, report);
    }
}

fn check_transition(transition: &PlannedCorrespondenceTransition, report: &mut V8ValidationReport) {
    check_identity(&transition.group_id, "transition.group_id", report);
    check_source_match(&transition.source, "transition.source", report);
    if transition.additional_sources.len() > MAX_V8_SCOPES {
        report.issues.push(V8ValidationIssue {
            code: "v8.bound_exceeded",
            field: "transition.additional_sources",
            message: format!("source count exceeds {MAX_V8_SCOPES}"),
        });
    }
    for source in &transition.additional_sources {
        check_source_match(source, "transition.additional_sources", report);
    }
    if transition.expected_output_paths.is_empty()
        || transition.expected_output_paths.len() > MAX_V8_SCOPES
    {
        report.issues.push(V8ValidationIssue {
            code: "v8.bound_exceeded",
            field: "transition.expected_output_paths",
            message: format!("output path count must be in 1..={MAX_V8_SCOPES}"),
        });
    }
    for path in &transition.expected_output_paths {
        check_repo_relative_path(path, "transition.expected_output_paths", report);
    }
}

fn check_view_roots(view: &V8IntentView, report: &mut V8ValidationReport) {
    if view.roots.len() > MAX_V8_ROOTS {
        report.issues.push(V8ValidationIssue {
            code: "v8.bound_exceeded",
            field: "roots",
            message: format!("root count exceeds {MAX_V8_ROOTS}"),
        });
    }
    if view.roots.is_empty() {
        report.issues.push(V8ValidationIssue {
            code: "v8.invalid_root",
            field: "roots",
            message: "selected views require an explicit, inferred, or virtual root".into(),
        });
    }
    if view
        .roots
        .iter()
        .any(|root| root.origin == RootOrigin::Explicit)
        && view
            .roots
            .iter()
            .any(|root| root.origin == RootOrigin::Virtual)
    {
        report.issues.push(V8ValidationIssue {
            code: "v8.invalid_root",
            field: "roots",
            message: "virtual roots are only valid when the view has no explicit root".into(),
        });
    }
    for root in &view.roots {
        check_identity(&root.root_id, "roots.root_id", report);
        if let Some(element_id) = &root.element_id {
            check_identity(element_id, "roots.element_id", report);
        }
        match root.origin {
            RootOrigin::Explicit if root.element_id.is_none() => {
                report.issues.push(V8ValidationIssue {
                    code: "v8.invalid_root",
                    field: "roots.element_id",
                    message: "explicit roots require an intent element identity".into(),
                });
            }
            RootOrigin::Virtual if root.element_id.is_some() => {
                report.issues.push(V8ValidationIssue {
                    code: "v8.invalid_root",
                    field: "roots.element_id",
                    message: "virtual roots must not claim an authored intent element".into(),
                });
            }
            _ => {}
        }
        if root.origin == RootOrigin::Explicit
            && root.element_id.as_ref().is_some_and(|root_element_id| {
                !view.elements.iter().any(|element| {
                    element.intent_element_id == *root_element_id && element.explicit_root
                })
            })
        {
            report.issues.push(V8ValidationIssue {
                code: "v8.invalid_root",
                field: "roots.element_id",
                message:
                    "explicit root element must be present and marked explicit in the selected view"
                        .into(),
            });
        }
    }
}

#[must_use]
pub fn validate_v8_intent_element(element: &V8IntentElement) -> V8ValidationReport {
    let mut report = V8ValidationReport::default();
    if element.schema_version != V8_INTENT_ELEMENT_SCHEMA_VERSION {
        report.issues.push(V8ValidationIssue {
            code: "v8.schema_version",
            field: "schema_version",
            message: format!("expected {V8_INTENT_ELEMENT_SCHEMA_VERSION}"),
        });
    }
    if element.record_type != "intent_element" {
        report.issues.push(V8ValidationIssue {
            code: "v8.record_type",
            field: "record_type",
            message: "expected intent_element".into(),
        });
    }
    check_identity(&element.intent_element_id, "intent_element_id", &mut report);
    check_identity(&element.revision_id, "revision_id", &mut report);
    if let Some(parent_id) = &element.parent_id {
        check_identity(parent_id, "parent_id", &mut report);
    }
    check_identity(&element.kind, "kind", &mut report);
    if let Some(project_id) = &element.project_id {
        check_project_id(project_id, "project_id", &mut report);
    }
    if let Some(path) = &element.repo_relative_path {
        check_identity(path, "repo_relative_path", &mut report);
        if path.as_str().starts_with('/')
            || path.as_str().starts_with("../")
            || path.as_str().contains("/../")
        {
            report.issues.push(V8ValidationIssue {
                code: "v8.invalid_scope",
                field: "repo_relative_path",
                message: "authored repository path must remain repository-relative".into(),
            });
        }
    }
    if element
        .name
        .as_ref()
        .is_some_and(|value| value.len() > MAX_V8_STRING_BYTES)
    {
        report.issues.push(V8ValidationIssue {
            code: "v8.bound_exceeded",
            field: "name",
            message: format!("name exceeds {MAX_V8_STRING_BYTES} bytes"),
        });
    }
    check_text(&element.recorded_at, "recorded_at", &mut report);
    check_json(&element.content, "content", &mut report);
    check_scope(&element.scope, &mut report);
    if element.extensions.len() > MAX_V8_EXTENSIONS {
        report.issues.push(V8ValidationIssue {
            code: "v8.bound_exceeded",
            field: "extensions",
            message: format!("extension count exceeds {MAX_V8_EXTENSIONS}"),
        });
    }
    for (key, value) in &element.extensions {
        check_text(key, "extensions.key", &mut report);
        check_json(value, "extensions", &mut report);
    }
    if let Some(kind) = &element.observed_kind {
        check_identity(kind, "observed_kind", &mut report);
    }
    if let Some(selector) = &element.selector {
        check_selector(selector, "selector", &mut report);
    }
    if element.tombstone && !element.content.is_null() {
        report.issues.push(V8ValidationIssue {
            code: "v8.tombstone_content",
            field: "content",
            message: "tombstones must not carry replacement content".into(),
        });
    }
    report
}

#[must_use]
pub fn validate_v8_intent_sources(sources: &[IntentViewSource]) -> V8ValidationReport {
    let mut report = V8ValidationReport::default();
    if sources.len() > MAX_V8_SOURCES {
        report.issues.push(V8ValidationIssue {
            code: "v8.bound_exceeded",
            field: "sources",
            message: format!("source count exceeds {MAX_V8_SOURCES}"),
        });
    }
    for source in sources {
        check_identity(&source.source_id, "source_id", &mut report);
        if let Some(version) = &source.version {
            check_version_selection(version, "source.version", &mut report);
        }
        check_scope(&source.scope, &mut report);
        if source.elements.len() > MAX_V8_ELEMENTS {
            report.issues.push(V8ValidationIssue {
                code: "v8.bound_exceeded",
                field: "elements",
                message: format!("element count exceeds {MAX_V8_ELEMENTS}"),
            });
        }
        for element in &source.elements {
            report
                .issues
                .extend(validate_v8_intent_element(element).issues);
        }
    }
    report
}

#[must_use]
pub fn validate_v8_planned_correspondence(planned: &V8PlannedCorrespondence) -> V8ValidationReport {
    let mut report = V8ValidationReport::default();
    if planned.schema_version != V8_PLANNED_CORRESPONDENCE_SCHEMA_VERSION {
        report.issues.push(V8ValidationIssue {
            code: "v8.schema_version",
            field: "schema_version",
            message: format!("expected {V8_PLANNED_CORRESPONDENCE_SCHEMA_VERSION}"),
        });
    }
    if planned.record_type != "planned_correspondence" {
        report.issues.push(V8ValidationIssue {
            code: "v8.record_type",
            field: "record_type",
            message: "expected planned_correspondence".into(),
        });
    }
    check_identity(
        &planned.planned_correspondence_id,
        "planned_correspondence_id",
        &mut report,
    );
    check_identity(&planned.intent_element_id, "intent_element_id", &mut report);
    check_version_selection(&planned.intent_version, "intent_version", &mut report);
    check_applicability(&planned.applicability, &mut report);
    check_identity(
        &planned.match_expectation.element_kind,
        "match.element_kind",
        &mut report,
    );
    if let Some(path) = &planned.match_expectation.repo_relative_path {
        check_repo_relative_path(path, "match.repo_relative_path", &mut report);
    }
    if let Some(language) = &planned.match_expectation.language {
        check_identity(language, "match.language", &mut report);
    }
    if let Some(selector) = &planned.match_expectation.selector {
        check_selector(selector, "match.selector", &mut report);
    }
    if let Some(transition) = &planned.transition {
        check_transition(transition, &mut report);
    }
    if let Some(advisory) = &planned.advisory {
        check_text(advisory, "advisory", &mut report);
    }
    report
}

#[must_use]
pub fn validate_v8_intent_view(view: &V8IntentView) -> V8ValidationReport {
    let mut report = V8ValidationReport::default();
    if view.schema_version != V8_INTENT_VIEW_SCHEMA_VERSION {
        report.issues.push(V8ValidationIssue {
            code: "v8.schema_version",
            field: "schema_version",
            message: format!("expected {V8_INTENT_VIEW_SCHEMA_VERSION}"),
        });
    }
    check_identity(&view.view_id, "view_id", &mut report);
    check_text(&view.view_witness, "view_witness", &mut report);
    if view.sources.len() > MAX_V8_SOURCES {
        report.issues.push(V8ValidationIssue {
            code: "v8.bound_exceeded",
            field: "sources",
            message: format!("source count exceeds {MAX_V8_SOURCES}"),
        });
    }
    report
        .issues
        .extend(validate_v8_intent_sources(&view.sources).issues);
    if view.elements.len() > MAX_V8_ELEMENTS {
        report.issues.push(V8ValidationIssue {
            code: "v8.bound_exceeded",
            field: "elements",
            message: format!("element count exceeds {MAX_V8_ELEMENTS}"),
        });
    }
    if view.conflicts.len() > MAX_V8_CONFLICTS {
        report.issues.push(V8ValidationIssue {
            code: "v8.bound_exceeded",
            field: "conflicts",
            message: format!("conflict count exceeds {MAX_V8_CONFLICTS}"),
        });
    }
    for element in &view.elements {
        report
            .issues
            .extend(validate_v8_intent_element(element).issues);
    }
    check_view_roots(view, &mut report);
    if let Some(scope) = &view.scope {
        check_scope(scope, &mut report);
    }
    for conflict in &view.conflicts {
        check_identity(&conflict.identity, "conflicts.identity", &mut report);
        check_text(&conflict.message, "conflicts.message", &mut report);
        if conflict.source_ids.len() > MAX_V8_SOURCE_IDS {
            report.issues.push(V8ValidationIssue {
                code: "v8.bound_exceeded",
                field: "conflicts.source_ids",
                message: format!("source count exceeds {MAX_V8_SOURCE_IDS}"),
            });
        }
        for source_id in &conflict.source_ids {
            check_identity(source_id, "conflicts.source_ids", &mut report);
        }
    }
    if let Some(truncation) = &view.truncation {
        if truncation.returned > truncation.total || truncation.returned != view.elements.len() {
            report.issues.push(V8ValidationIssue {
                code: "v8.invalid_truncation",
                field: "truncation",
                message: "returned must equal the element count and not exceed total".into(),
            });
        }
        if truncation.truncated != (truncation.returned < truncation.total) {
            report.issues.push(V8ValidationIssue {
                code: "v8.invalid_truncation",
                field: "truncation.truncated",
                message: "truncated must report whether total exceeds returned".into(),
            });
        }
        if truncation.returned > MAX_V8_ELEMENTS {
            report.issues.push(V8ValidationIssue {
                code: "v8.bound_exceeded",
                field: "truncation",
                message: format!("returned count exceeds {MAX_V8_ELEMENTS}"),
            });
        }
    }
    report
}

#[must_use]
pub fn validate_v8_observation_evidence(evidence: &V8ObservationEvidence) -> V8ValidationReport {
    let mut report = V8ValidationReport::default();
    if let Some(snapshot) = &evidence.snapshot {
        check_identity(
            &snapshot.snapshot_id,
            "observation.snapshot.snapshot_id",
            &mut report,
        );
        check_identity(
            &snapshot.observed_at,
            "observation.snapshot.observed_at",
            &mut report,
        );
        check_identity(
            &snapshot.provider_id,
            "observation.snapshot.provider_id",
            &mut report,
        );
        if snapshot.input_witnesses.len() > MAX_V8_INPUT_WITNESSES {
            report.issues.push(V8ValidationIssue {
                code: "v8.bound_exceeded",
                field: "observation.snapshot.input_witnesses",
                message: format!("snapshot input witness count exceeds {MAX_V8_INPUT_WITNESSES}"),
            });
        }
    }
    if let Some(snapshot_id) = &evidence.snapshot_id {
        check_identity(snapshot_id, "observation.snapshot_id", &mut report);
        if evidence
            .snapshot
            .as_ref()
            .is_some_and(|snapshot| snapshot.snapshot_id != *snapshot_id)
        {
            report.issues.push(V8ValidationIssue {
                code: "v8.snapshot_mismatch",
                field: "observation.snapshot_id",
                message: "snapshot_id must match the full snapshot witness".into(),
            });
        }
    }
    if evidence.candidate_ids.len() > MAX_V8_CANDIDATES
        || evidence.candidate_witnesses.len() > MAX_V8_CANDIDATES
    {
        report.issues.push(V8ValidationIssue {
            code: "v8.bound_exceeded",
            field: "observation.candidate_ids",
            message: format!("candidate evidence exceeds {MAX_V8_CANDIDATES} entries"),
        });
    }
    for id in &evidence.candidate_ids {
        check_identity(id, "observation.candidate_ids", &mut report);
    }
    if let Some(scope) = &evidence.scope {
        check_scope(scope, &mut report);
    }
    report
}

#[must_use]
pub fn validate_v8_correspondence_candidate(
    candidate: &V8CorrespondenceCandidate,
) -> V8ValidationReport {
    let mut report = V8ValidationReport::default();
    check_identity(&candidate.element_id, "candidates.element_id", &mut report);
    if let Some(revision) = &candidate.revision_id {
        check_identity(revision, "candidates.revision_id", &mut report);
    }
    if let Some(path) = &candidate.repo_relative_path {
        check_repo_relative_path(path, "candidates.repo_relative_path", &mut report);
    }
    report
}

#[must_use]
pub fn validate_v8_guardrail(guardrail: &V8Guardrail) -> V8ValidationReport {
    let mut report = V8ValidationReport::default();
    check_identity(
        &guardrail.policy_profile,
        "guardrail.policy_profile",
        &mut report,
    );
    check_text(&guardrail.reason, "guardrail.reason", &mut report);
    if let Some(severity) = &guardrail.severity {
        check_identity(severity, "guardrail.severity", &mut report);
    }
    report
}

#[must_use]
pub fn validate_v8_legacy_projection(projection: &V8LegacyProjection) -> V8ValidationReport {
    let mut report = V8ValidationReport::default();
    if projection.schema_version != V8_LEGACY_PROJECTION_SCHEMA_VERSION {
        report.issues.push(V8ValidationIssue {
            code: "v8.schema_version",
            field: "legacy_projection.schema_version",
            message: format!("expected {V8_LEGACY_PROJECTION_SCHEMA_VERSION}"),
        });
    }
    if projection.projection.trim().is_empty() {
        report.issues.push(V8ValidationIssue {
            code: "v8.invalid_projection",
            field: "legacy_projection.projection",
            message: "legacy projection must be nonblank".into(),
        });
    }
    check_text(
        &projection.projection,
        "legacy_projection.projection",
        &mut report,
    );
    report
}

#[must_use]
pub fn validate_v8_correspondence_result(result: &V8CorrespondenceResult) -> V8ValidationReport {
    let mut report = V8ValidationReport::default();
    if result.schema_version != V8_CORRESPONDENCE_RESULT_SCHEMA_VERSION {
        report.issues.push(V8ValidationIssue {
            code: "v8.schema_version",
            field: "schema_version",
            message: format!("expected {V8_CORRESPONDENCE_RESULT_SCHEMA_VERSION}"),
        });
    }
    check_identity(&result.intent_element_id, "intent_element_id", &mut report);
    check_identity(
        &result.intent_revision_id,
        "intent_revision_id",
        &mut report,
    );
    if matches!(
        result.intent_version_status,
        IntentVersionStatus::WorkingPinned
            | IntentVersionStatus::ProposedPinned
            | IntentVersionStatus::AcceptedPinned
            | IntentVersionStatus::HistoricalPinned
    ) && result.intent_content_witness.is_none()
    {
        report.issues.push(V8ValidationIssue {
            code: "v8.missing_pinned_witness",
            field: "intent_content_witness",
            message: "pinned results require an exact content witness".into(),
        });
    }
    report
        .issues
        .extend(validate_v8_guardrail(&result.guardrail).issues);
    if result.candidates.len() > MAX_V8_CANDIDATES {
        report.issues.push(V8ValidationIssue {
            code: "v8.bound_exceeded",
            field: "candidates",
            message: format!("candidate count exceeds {MAX_V8_CANDIDATES}"),
        });
    }
    if result.diagnostics.len() > MAX_V8_DIAGNOSTICS {
        report.issues.push(V8ValidationIssue {
            code: "v8.bound_exceeded",
            field: "diagnostics",
            message: format!("diagnostic count exceeds {MAX_V8_DIAGNOSTICS}"),
        });
    }
    for diagnostic in &result.diagnostics {
        check_text(&diagnostic.code, "diagnostics.code", &mut report);
        check_text(&diagnostic.message, "diagnostics.message", &mut report);
        if let Some(kind) = &diagnostic.semantic_kind {
            check_identity(kind, "diagnostics.semantic_kind", &mut report);
        }
        if let Some(kind) = &diagnostic.observed_kind {
            check_identity(kind, "diagnostics.observed_kind", &mut report);
        }
    }
    for candidate in &result.candidates {
        report
            .issues
            .extend(validate_v8_correspondence_candidate(candidate).issues);
    }
    report
        .issues
        .extend(validate_v8_observation_evidence(&result.observation).issues);
    if let Some(projection) = &result.legacy_projection {
        report
            .issues
            .extend(validate_v8_legacy_projection(projection).issues);
    }
    report
}

/// Decode and validate one v8 intent element without consulting repository state.
///
/// # Errors
/// Returns a stable message when JSON decoding or v8 validation fails.
pub fn decode_v8_intent_element(input: &str) -> Result<V8IntentElement, String> {
    let element: V8IntentElement =
        serde_json::from_str(input).map_err(|error| error.to_string())?;
    let report = validate_v8_intent_element(&element);
    report
        .issues
        .first()
        .map_or(Ok(element), |issue| Err(issue.to_string()))
}

/// Decode and validate one v8 planned correspondence without accepting it.
///
/// # Errors
/// Returns a stable message when JSON decoding or v8 validation fails.
pub fn decode_v8_planned_correspondence(input: &str) -> Result<V8PlannedCorrespondence, String> {
    let planned: V8PlannedCorrespondence =
        serde_json::from_str(input).map_err(|error| error.to_string())?;
    let report = validate_v8_planned_correspondence(&planned);
    report
        .issues
        .first()
        .map_or(Ok(planned), |issue| Err(issue.to_string()))
}

/// Decode and validate one v8 effective intent view.
///
/// # Errors
/// Returns a stable message when JSON decoding or v8 validation fails.
pub fn decode_v8_intent_view(input: &str) -> Result<V8IntentView, String> {
    let view: V8IntentView = serde_json::from_str(input).map_err(|error| error.to_string())?;
    let report = validate_v8_intent_view(&view);
    report
        .issues
        .first()
        .map_or(Ok(view), |issue| Err(issue.to_string()))
}

/// Decode and validate one v8 correspondence result.
///
/// # Errors
/// Returns a stable message when JSON decoding or v8 validation fails.
pub fn decode_v8_correspondence_result(input: &str) -> Result<V8CorrespondenceResult, String> {
    let result: V8CorrespondenceResult =
        serde_json::from_str(input).map_err(|error| error.to_string())?;
    let report = validate_v8_correspondence_result(&result);
    report
        .issues
        .first()
        .map_or(Ok(result), |issue| Err(issue.to_string()))
}

/// Decode and validate one v8 observation evidence record.
///
/// # Errors
/// Returns a stable message when JSON decoding or v8 validation fails.
pub fn decode_v8_observation_evidence(input: &str) -> Result<V8ObservationEvidence, String> {
    let evidence: V8ObservationEvidence =
        serde_json::from_str(input).map_err(|error| error.to_string())?;
    let report = validate_v8_observation_evidence(&evidence);
    report
        .issues
        .first()
        .map_or(Ok(evidence), |issue| Err(issue.to_string()))
}

/// Decode and validate one v8 correspondence candidate.
///
/// # Errors
/// Returns a stable message when JSON decoding or v8 validation fails.
pub fn decode_v8_correspondence_candidate(
    input: &str,
) -> Result<V8CorrespondenceCandidate, String> {
    let candidate: V8CorrespondenceCandidate =
        serde_json::from_str(input).map_err(|error| error.to_string())?;
    let report = validate_v8_correspondence_candidate(&candidate);
    report
        .issues
        .first()
        .map_or(Ok(candidate), |issue| Err(issue.to_string()))
}

/// Decode and validate one v8 guardrail.
///
/// # Errors
/// Returns a stable message when JSON decoding or v8 validation fails.
pub fn decode_v8_guardrail(input: &str) -> Result<V8Guardrail, String> {
    let guardrail: V8Guardrail = serde_json::from_str(input).map_err(|error| error.to_string())?;
    let report = validate_v8_guardrail(&guardrail);
    report
        .issues
        .first()
        .map_or(Ok(guardrail), |issue| Err(issue.to_string()))
}

/// Decode and validate one v8 legacy projection.
///
/// # Errors
/// Returns a stable message when JSON decoding or v8 validation fails.
pub fn decode_v8_legacy_projection(input: &str) -> Result<V8LegacyProjection, String> {
    let projection: V8LegacyProjection =
        serde_json::from_str(input).map_err(|error| error.to_string())?;
    let report = validate_v8_legacy_projection(&projection);
    report
        .issues
        .first()
        .map_or(Ok(projection), |issue| Err(issue.to_string()))
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct V8SchemaManifest {
    pub schema_version: &'static str,
    pub system_spec_version: &'static str,
    pub record_schema_versions: BTreeMap<&'static str, &'static str>,
    /// Discoverable optional fields whose semantics are part of the native
    /// contract rather than provider-specific extensions.
    pub optional_record_fields: BTreeMap<&'static str, Vec<&'static str>>,
}

#[must_use]
pub fn v8_schema_manifest() -> V8SchemaManifest {
    V8SchemaManifest {
        schema_version: V8_SCHEMA_MANIFEST_VERSION,
        system_spec_version: V8_SYSTEM_SPEC_VERSION,
        record_schema_versions: BTreeMap::from([
            ("intent_element", V8_INTENT_ELEMENT_SCHEMA_VERSION),
            ("intent_view", V8_INTENT_VIEW_SCHEMA_VERSION),
            (
                "planned_correspondence",
                V8_PLANNED_CORRESPONDENCE_SCHEMA_VERSION,
            ),
            (
                "correspondence_result",
                V8_CORRESPONDENCE_RESULT_SCHEMA_VERSION,
            ),
            ("legacy_projection", V8_LEGACY_PROJECTION_SCHEMA_VERSION),
        ]),
        optional_record_fields: BTreeMap::from([
            ("intent_element", vec!["observed_kind"]),
            ("correspondence_result", vec!["diagnostics"]),
        ]),
    }
}

#[must_use]
pub fn v8_content_witness<T: Serialize>(value: &T) -> Option<ContentWitness> {
    let bytes = serde_json::to_vec(value).ok()?;
    let mut digest = Sha256::new();
    digest.update(b"elements.specification-8.content/1\0");
    digest.update(bytes);
    ContentWitness::new(format!("sha256:{:x}", digest.finalize())).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity(value: &str) -> V6Identity {
        V6Identity::new(value).unwrap()
    }
    fn witness(byte: char) -> ContentWitness {
        ContentWitness::new(format!("sha256:{}", byte.to_string().repeat(64))).unwrap()
    }

    fn element() -> V8IntentElement {
        V8IntentElement {
            schema_version: V8_INTENT_ELEMENT_SCHEMA_VERSION.into(),
            record_type: "intent_element".into(),
            intent_element_id: identity("intent:service"),
            revision_id: identity("revision:service:1"),
            content_witness: Some(witness('a')),
            lifecycle: WorkingIntentLifecycle::Working,
            project_id: None,
            parent_id: None,
            explicit_root: false,
            kind: identity("file"),
            observed_kind: None,
            name: Some("service".into()),
            repo_relative_path: Some(identity("src/service.py")),
            language: Some(identity("python")),
            selector: None,
            scope: IntentScope::default(),
            tombstone: false,
            content: serde_json::json!({"desired":true}),
            recorded_at: "2026-08-17T00:00:00Z".into(),
            extensions: BTreeMap::new(),
        }
    }

    fn scope() -> IntentScope {
        IntentScope {
            element_ids: vec![identity("intent:service")],
            path_patterns: vec![identity("src/**/*.rs")],
            repository: Some(identity("repository:service")),
            project_id: Some(ProjectId::new("project:service").unwrap()),
        }
    }

    fn applicability() -> ApplicabilityContext {
        serde_json::from_value(serde_json::json!({
            "project_id": "project:service",
            "repository": "repository:service",
            "scope_element_ids": ["intent:service"],
            "scope_path_patterns": ["src/**/*.rs"],
            "runtime_interval": {
                "start": "2026-08-17T00:00:00Z",
                "end": "2026-08-17T01:00:00Z"
            }
        }))
        .unwrap()
    }

    fn planned(intent_version: IntentVersionSelection) -> V8PlannedCorrespondence {
        V8PlannedCorrespondence {
            schema_version: V8_PLANNED_CORRESPONDENCE_SCHEMA_VERSION.into(),
            record_type: "planned_correspondence".into(),
            planned_correspondence_id: identity("planned-correspondence:service"),
            intent_element_id: identity("intent:service"),
            intent_version,
            applicability: applicability(),
            match_expectation: V8MatchExpectation {
                element_kind: identity("file"),
                repo_relative_path: Some(identity("src/service.rs")),
                language: Some(identity("rust")),
                selector: Some(V8Selector {
                    element_ids: Vec::new(),
                    element_kinds: vec![identity("file")],
                    path_patterns: vec![identity("src/**/*.rs")],
                    languages: vec![identity("rust")],
                    tags: vec![identity("role:service")],
                }),
                cardinality: V8Cardinality::Any,
            },
            transition: None,
            advisory: Some("Keep the service in the domain package.".into()),
            guardrail_policy: Some(GuardrailPolicy::Advisory),
        }
    }

    fn snapshot() -> SnapshotWitness {
        SnapshotWitness {
            snapshot_id: identity("snapshot:42"),
            content_witness: witness('c'),
            observed_at: identity("2026-08-17T00:00:00Z"),
            provider_id: identity("provider:elements"),
            input_witnesses: vec![witness('d')],
        }
    }

    fn result(
        intent_version_status: IntentVersionStatus,
        intent_content_witness: Option<ContentWitness>,
    ) -> V8CorrespondenceResult {
        V8CorrespondenceResult {
            schema_version: V8_CORRESPONDENCE_RESULT_SCHEMA_VERSION.into(),
            intent_element_id: identity("intent:service"),
            intent_version_status,
            intent_lifecycle: WorkingIntentLifecycle::Working,
            intent_revision_id: identity("revision:service:1"),
            intent_content_witness,
            finding: V8Finding::Matched,
            confidence: V8Confidence::Exact,
            observation: V8ObservationEvidence {
                coverage: ObservationCoverage::Complete,
                snapshot: Some(snapshot()),
                snapshot_id: Some(identity("snapshot:42")),
                candidate_ids: vec![identity("source:service")],
                candidate_witnesses: vec![witness('e')],
                scope: Some(scope()),
            },
            candidates: vec![V8CorrespondenceCandidate {
                element_id: identity("source:service"),
                revision_id: Some(identity("source-revision:service:1")),
                content_witness: Some(witness('e')),
                repo_relative_path: Some(identity("src/service.rs")),
            }],
            diagnostics: Vec::new(),
            guardrail: V8Guardrail {
                decision: GuardrailDecision::Allow,
                policy: GuardrailPolicy::Informational,
                policy_profile: default_guardrail_profile(),
                reason: "exact read-only match".into(),
                severity: Some(identity("info")),
            },
            candidates_truncated: false,
            legacy_projection: Some(V8LegacyProjection {
                schema_version: V8_LEGACY_PROJECTION_SCHEMA_VERSION.into(),
                state: V7LegacyFinding::Satisfied,
                projection: "derived_v7_read_projection".into(),
            }),
        }
    }

    #[test]
    fn v8_element_round_trips_and_validates() {
        let mut value = element();
        value.observed_kind = Some(identity("package"));
        let encoded = serde_json::to_string(&value).unwrap();
        let decoded: V8IntentElement = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, value);
        assert!(validate_v8_intent_element(&decoded).is_valid());
        assert_eq!(v8_intent_observed_kind(&decoded), Some(identity("package")));
    }

    #[test]
    fn pinned_version_requires_exact_identity_and_witness() {
        let value = IntentVersionSelection::Pinned {
            revision_id: identity("revision:1"),
            witness: witness('b'),
            object_id: Some(identity("object:1")),
        };
        let decoded: IntentVersionSelection =
            serde_json::from_value(serde_json::to_value(&value).unwrap()).unwrap();
        assert_eq!(decoded, value);
        assert!(
            serde_json::from_value::<IntentVersionSelection>(
                serde_json::json!({"mode":"pinned","revision_id":"revision:1"})
            )
            .is_err()
        );
    }

    #[test]
    fn current_and_pinned_planned_records_round_trip_and_validate() {
        for version in [
            IntentVersionSelection::Current,
            IntentVersionSelection::Pinned {
                revision_id: identity("revision:service:1"),
                witness: witness('a'),
                object_id: Some(identity("object:service:1")),
            },
        ] {
            let value = planned(version);
            let encoded = serde_json::to_string(&value).unwrap();
            assert_eq!(decode_v8_planned_correspondence(&encoded).unwrap(), value);
            assert!(validate_v8_planned_correspondence(&value).is_valid());
        }
    }

    #[test]
    fn current_and_pinned_results_require_exact_content_identity() {
        let current = result(IntentVersionStatus::WorkingUnpinned, None);
        let current_encoded = serde_json::to_string(&current).unwrap();
        assert_eq!(
            decode_v8_correspondence_result(&current_encoded).unwrap(),
            current
        );

        let pinned = result(IntentVersionStatus::WorkingPinned, Some(witness('a')));
        let pinned_encoded = serde_json::to_string(&pinned).unwrap();
        assert_eq!(
            decode_v8_correspondence_result(&pinned_encoded).unwrap(),
            pinned
        );

        let missing_revision = serde_json::to_value(&current)
            .unwrap()
            .as_object()
            .unwrap()
            .iter()
            .filter(|(key, _)| key.as_str() != "intent_revision_id")
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect::<serde_json::Map<_, _>>();
        assert!(
            serde_json::from_value::<V8CorrespondenceResult>(Value::Object(missing_revision))
                .is_err()
        );

        let invalid_pinned = result(IntentVersionStatus::WorkingPinned, None);
        assert_eq!(
            validate_v8_correspondence_result(&invalid_pinned).issues[0].code,
            "v8.missing_pinned_witness"
        );

        let mut oversized_diagnostics = result(IntentVersionStatus::WorkingUnpinned, None);
        oversized_diagnostics.diagnostics = (0..=MAX_V8_DIAGNOSTICS)
            .map(|_| V8CorrespondenceDiagnostic {
                code: "correspondence.example".into(),
                message: "kind requires an explicit observed target".into(),
                semantic_kind: None,
                observed_kind: None,
            })
            .collect();
        assert!(
            validate_v8_correspondence_result(&oversized_diagnostics)
                .issues
                .iter()
                .any(|issue| issue.field == "diagnostics")
        );

        let mut oversized_message = result(IntentVersionStatus::WorkingUnpinned, None);
        oversized_message.diagnostics = vec![V8CorrespondenceDiagnostic {
            code: "c".into(),
            message: "m".repeat(MAX_V8_STRING_BYTES + 1),
            semantic_kind: None,
            observed_kind: None,
        }];
        assert!(
            validate_v8_correspondence_result(&oversized_message)
                .issues
                .iter()
                .any(|issue| issue.field == "diagnostics.message")
        );
    }

    #[test]
    fn unknown_lifecycle_remains_readable() {
        let mut value = serde_json::to_value(element()).unwrap();
        value["lifecycle"] = serde_json::json!("vendor_future");
        let decoded: V8IntentElement = serde_json::from_value(value).unwrap();
        assert_eq!(decoded.lifecycle, WorkingIntentLifecycle::Unknown);
    }

    #[test]
    fn bounds_are_deterministic() {
        let mut value = element();
        value.scope.element_ids = (0..=MAX_V8_SCOPES)
            .map(|n| identity(&format!("id:{n}")))
            .collect();
        assert_eq!(
            validate_v8_intent_element(&value).issues[0].code,
            "v8.bound_exceeded"
        );

        let mut evidence = result(IntentVersionStatus::WorkingUnpinned, None).observation;
        evidence.snapshot.as_mut().unwrap().input_witnesses =
            vec![witness('f'); MAX_V8_INPUT_WITNESSES + 1];
        assert_eq!(
            validate_v8_observation_evidence(&evidence).issues[0].field,
            "observation.snapshot.input_witnesses"
        );

        let mut oversized_interval = planned(IntentVersionSelection::Current);
        oversized_interval
            .applicability
            .runtime_interval
            .as_mut()
            .unwrap()
            .start = identity(&"s".repeat(MAX_V8_STRING_BYTES + 1));
        assert!(
            validate_v8_planned_correspondence(&oversized_interval)
                .issues
                .iter()
                .any(|issue| issue.field == "applicability.runtime_interval.start")
        );

        let mut invalid_path = planned(IntentVersionSelection::Current);
        invalid_path.match_expectation.repo_relative_path = Some(identity("src/../service.rs"));
        assert!(
            validate_v8_planned_correspondence(&invalid_path)
                .issues
                .iter()
                .any(|issue| issue.field == "match.repo_relative_path")
        );
    }

    #[test]
    fn manifest_advertises_v8_records() {
        let manifest = v8_schema_manifest();
        assert_eq!(manifest.system_spec_version, "8.0");
        assert_eq!(
            manifest.record_schema_versions["intent_view"],
            V8_INTENT_VIEW_SCHEMA_VERSION
        );
    }

    #[allow(clippy::too_many_lines)]
    #[test]
    fn every_recommended_v8_enum_value_round_trips() {
        for value in [IntentVersionMode::Current, IntentVersionMode::Pinned] {
            assert_eq!(
                serde_json::from_value::<IntentVersionMode>(serde_json::to_value(value).unwrap())
                    .unwrap(),
                value
            );
        }
        for value in [
            WorkingIntentLifecycle::Working,
            WorkingIntentLifecycle::Proposed,
            WorkingIntentLifecycle::Accepted,
            WorkingIntentLifecycle::Superseded,
            WorkingIntentLifecycle::Retired,
            WorkingIntentLifecycle::Unknown,
        ] {
            assert_eq!(
                serde_json::from_value::<WorkingIntentLifecycle>(
                    serde_json::to_value(value).unwrap()
                )
                .unwrap(),
                value
            );
        }
        for value in [
            IntentViewSourceKind::Working,
            IntentViewSourceKind::Accepted,
            IntentViewSourceKind::Imported,
            IntentViewSourceKind::Historical,
        ] {
            assert_eq!(
                serde_json::from_value::<IntentViewSourceKind>(
                    serde_json::to_value(value).unwrap()
                )
                .unwrap(),
                value
            );
        }
        for value in [
            RootOrigin::Explicit,
            RootOrigin::Virtual,
            RootOrigin::Inferred,
        ] {
            assert_eq!(
                serde_json::from_value::<RootOrigin>(serde_json::to_value(value).unwrap()).unwrap(),
                value
            );
        }
        for value in [
            IntentViewConflictKind::DuplicateIdentity,
            IntentViewConflictKind::ConflictingPins,
            IntentViewConflictKind::InvalidOverlay,
            IntentViewConflictKind::ScopeMismatch,
        ] {
            assert_eq!(
                serde_json::from_value::<IntentViewConflictKind>(
                    serde_json::to_value(value).unwrap()
                )
                .unwrap(),
                value
            );
        }
        for value in [
            V8Cardinality::One,
            V8Cardinality::OneOrMore,
            V8Cardinality::ZeroOrOne,
            V8Cardinality::Any,
        ] {
            assert_eq!(
                serde_json::from_value::<V8Cardinality>(serde_json::to_value(value).unwrap())
                    .unwrap(),
                value
            );
        }
        for value in [
            V8Finding::Matched,
            V8Finding::Absent,
            V8Finding::NotYetRealized,
            V8Finding::Ambiguous,
            V8Finding::PartiallyRealized,
            V8Finding::Conflicting,
            V8Finding::OutsideScope,
            V8Finding::Unknown,
            V8Finding::Unsupported,
        ] {
            assert_eq!(
                serde_json::from_value::<V8Finding>(serde_json::to_value(value).unwrap()).unwrap(),
                value
            );
        }
        for value in [
            IntentVersionStatus::WorkingUnpinned,
            IntentVersionStatus::ProposedUnpinned,
            IntentVersionStatus::AcceptedUnpinned,
            IntentVersionStatus::HistoricalUnpinned,
            IntentVersionStatus::WorkingPinned,
            IntentVersionStatus::ProposedPinned,
            IntentVersionStatus::AcceptedPinned,
            IntentVersionStatus::HistoricalPinned,
            IntentVersionStatus::Unknown,
        ] {
            assert_eq!(
                serde_json::from_value::<IntentVersionStatus>(serde_json::to_value(value).unwrap())
                    .unwrap(),
                value
            );
        }
        for value in [
            ObservationCoverage::Complete,
            ObservationCoverage::Partial,
            ObservationCoverage::Stale,
            ObservationCoverage::Missing,
            ObservationCoverage::Conflicting,
        ] {
            assert_eq!(
                serde_json::from_value::<ObservationCoverage>(serde_json::to_value(value).unwrap())
                    .unwrap(),
                value
            );
        }
        for value in [
            V8Confidence::Exact,
            V8Confidence::Inferred,
            V8Confidence::Ambiguous,
            V8Confidence::Indeterminate,
        ] {
            assert_eq!(
                serde_json::from_value::<V8Confidence>(serde_json::to_value(value).unwrap())
                    .unwrap(),
                value
            );
        }
        for value in [
            GuardrailPolicy::Informational,
            GuardrailPolicy::Advisory,
            GuardrailPolicy::Required,
            GuardrailPolicy::Blocking,
        ] {
            assert_eq!(
                serde_json::from_value::<GuardrailPolicy>(serde_json::to_value(value).unwrap())
                    .unwrap(),
                value
            );
        }
        for value in [
            GuardrailDecision::Allow,
            GuardrailDecision::Advise,
            GuardrailDecision::Require,
            GuardrailDecision::Block,
        ] {
            assert_eq!(
                serde_json::from_value::<GuardrailDecision>(serde_json::to_value(value).unwrap())
                    .unwrap(),
                value
            );
        }
        for value in [
            V7LegacyFinding::Satisfied,
            V7LegacyFinding::Missing,
            V7LegacyFinding::Ambiguous,
            V7LegacyFinding::Indeterminate,
        ] {
            assert_eq!(
                serde_json::from_value::<V7LegacyFinding>(serde_json::to_value(value).unwrap())
                    .unwrap(),
                value
            );
        }
    }

    #[test]
    fn normative_result_fixture_decodes_with_compact_evidence() {
        let fixture = r#"{
          "schema_version": "elements.correspondence-result/8.0",
          "intent_element_id": "intent:account-service",
          "intent_revision_id": "intent-revision:account-service:working-42",
          "intent_version_status": "working_unpinned",
          "intent_lifecycle": "working",
          "finding": "matched",
          "confidence": "exact",
          "observation": {
            "coverage": "complete",
            "snapshot_id": "snapshot:42"
          },
          "candidates": [{
            "element_id": "source:file:src/domain/accounts/service.py",
            "repo_relative_path": "src/domain/accounts/service.py"
          }],
          "guardrail": {
            "decision": "allow",
            "severity": "info"
          }
        }"#;
        let result = decode_v8_correspondence_result(fixture).unwrap();
        assert_eq!(
            result.intent_revision_id,
            identity("intent-revision:account-service:working-42")
        );
        assert_eq!(
            result.observation.snapshot_id,
            Some(identity("snapshot:42"))
        );
        assert_eq!(result.guardrail.policy, GuardrailPolicy::Informational);
        assert!(validate_v8_correspondence_result(&result).is_valid());
        let round_trip: V8CorrespondenceResult =
            serde_json::from_str(&serde_json::to_string(&result).unwrap()).unwrap();
        assert_eq!(round_trip, result);
    }

    #[test]
    fn nested_v8_contracts_validate_and_decode() {
        let mut rooted_element = element();
        rooted_element.explicit_root = true;
        let view = V8IntentView {
            schema_version: V8_INTENT_VIEW_SCHEMA_VERSION.into(),
            view_id: identity("view:working"),
            sources: vec![IntentViewSource {
                source_id: identity("source:working"),
                kind: IntentViewSourceKind::Working,
                precedence: 1,
                version: Some(IntentVersionSelection::Pinned {
                    revision_id: identity("revision:service:1"),
                    witness: witness('a'),
                    object_id: Some(identity("object:service:1")),
                }),
                lifecycle: Some(WorkingIntentLifecycle::Working),
                elements: vec![rooted_element.clone()],
                scope: scope(),
            }],
            elements: vec![rooted_element],
            conflicts: vec![IntentViewConflict {
                kind: IntentViewConflictKind::DuplicateIdentity,
                identity: identity("intent:service"),
                source_ids: vec![identity("source:working")],
                message: "example conflict".into(),
            }],
            roots: vec![V8ViewRoot {
                root_id: identity("intent:service"),
                origin: RootOrigin::Explicit,
                element_id: Some(identity("intent:service")),
            }],
            scope: Some(scope()),
            view_witness: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                .into(),
            truncation: Some(V8ViewTruncation {
                truncated: true,
                returned: 1,
                total: MAX_V8_ELEMENTS + 1,
            }),
        };
        let encoded = serde_json::to_string(&view).unwrap();
        assert_eq!(decode_v8_intent_view(&encoded).unwrap(), view);
        assert!(validate_v8_intent_view(&view).is_valid());

        let mut virtual_view = view.clone();
        virtual_view.view_id = identity("view:virtual");
        virtual_view.elements[0].explicit_root = false;
        virtual_view.sources[0].elements[0].explicit_root = false;
        virtual_view.roots = vec![V8ViewRoot {
            root_id: identity("virtual-root:1"),
            origin: RootOrigin::Virtual,
            element_id: None,
        }];
        let encoded = serde_json::to_string(&virtual_view).unwrap();
        assert_eq!(decode_v8_intent_view(&encoded).unwrap(), virtual_view);
        assert!(validate_v8_intent_view(&virtual_view).is_valid());

        let mut false_truncation = view;
        false_truncation.truncation.as_mut().unwrap().truncated = false;
        assert!(
            validate_v8_intent_view(&false_truncation)
                .issues
                .iter()
                .any(|issue| issue.field == "truncation.truncated")
        );
    }

    #[test]
    fn evidence_candidates_guardrails_and_legacy_projections_round_trip() {
        let value = result(IntentVersionStatus::WorkingPinned, Some(witness('a')));
        let encoded = serde_json::to_string(&value).unwrap();
        assert_eq!(decode_v8_correspondence_result(&encoded).unwrap(), value);
        assert!(validate_v8_correspondence_result(&value).is_valid());

        let evidence = value.observation.clone();
        assert_eq!(
            decode_v8_observation_evidence(&serde_json::to_string(&evidence).unwrap()).unwrap(),
            evidence
        );
        let candidate = value.candidates[0].clone();
        assert_eq!(
            decode_v8_correspondence_candidate(&serde_json::to_string(&candidate).unwrap())
                .unwrap(),
            candidate
        );
        let guardrail = value.guardrail.clone();
        assert_eq!(
            decode_v8_guardrail(&serde_json::to_string(&guardrail).unwrap()).unwrap(),
            guardrail
        );
        let projection = value.legacy_projection.unwrap();
        assert_eq!(
            decode_v8_legacy_projection(&serde_json::to_string(&projection).unwrap()).unwrap(),
            projection
        );
    }

    #[test]
    fn v6_and_v7_fixtures_remain_byte_stable() {
        const V6_GOLDEN: &str =
            include_str!("../../../testdata/specification-v6/wire-contracts.jsonl");
        const V7_FIXTURE: &str = r#"{"schema_version":"elements.planned-correspondence/1.0","record_type":"planned_correspondence","planned_correspondence_id":"planned-correspondence:service","planned_assertion_id":"plan:service","applicability":{"project_id":"project:service"},"match":{"element_kind":"file","repo_relative_path":"src/service.rs","language":"rust"},"advisory":"Keep the service in the domain package."}"#;
        for fixture in V6_GOLDEN.lines().filter(|line| !line.trim().is_empty()) {
            let decoded = crate::decode_v6_record(fixture).unwrap();
            assert_eq!(serde_json::to_string(&decoded).unwrap(), fixture);
        }

        let decoded: crate::PlannedCorrespondence = serde_json::from_str(V7_FIXTURE).unwrap();
        assert!(decoded.validate().is_ok());
        assert_eq!(serde_json::to_string(&decoded).unwrap(), V7_FIXTURE);
    }
}
