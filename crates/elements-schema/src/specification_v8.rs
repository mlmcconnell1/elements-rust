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
#[serde(deny_unknown_fields)]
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent_revision_id: Option<V6Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent_content_witness: Option<ContentWitness>,
    pub finding: V8Finding,
    pub confidence: V8Confidence,
    pub observation: V8ObservationEvidence,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub candidates: Vec<V8CorrespondenceCandidate>,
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
        check_identity(pattern, "scope.path_patterns", report);
        if pattern.as_str().starts_with('/')
            || pattern.as_str().starts_with("../")
            || pattern.as_str().contains("/../")
        {
            report.issues.push(V8ValidationIssue {
                code: "v8.invalid_scope",
                field: "scope.path_patterns",
                message: "scope path must be repository-relative".into(),
            });
        }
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
            check_identity(id, field, report);
            if dimension == "path_patterns"
                && (id.as_str().starts_with('/')
                    || id.as_str().starts_with("../")
                    || id.as_str().contains("/../"))
            {
                report.issues.push(V8ValidationIssue {
                    code: "v8.invalid_scope",
                    field,
                    message: "selector path must be repository-relative".into(),
                });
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
        check_identity(path, "applicability.scope_path_patterns", report);
        if path.as_str().starts_with('/')
            || path.as_str().starts_with("../")
            || path.as_str().contains("/../")
        {
            report.issues.push(V8ValidationIssue {
                code: "v8.invalid_scope",
                field: "applicability.scope_path_patterns",
                message: "scope path must be repository-relative".into(),
            });
        }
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
}

fn check_source_match(
    source: &crate::PlannedSourceMatch,
    field: &'static str,
    report: &mut V8ValidationReport,
) {
    check_identity(&source.element_kind, field, report);
    check_identity(&source.repo_relative_path, field, report);
    if source.repo_relative_path.as_str().starts_with('/')
        || source.repo_relative_path.as_str().starts_with("../")
        || source.repo_relative_path.as_str().contains("/../")
    {
        report.issues.push(V8ValidationIssue {
            code: "v8.invalid_scope",
            field,
            message: "path must be repository-relative".into(),
        });
    }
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
        check_identity(path, "transition.expected_output_paths", report);
        if path.as_str().starts_with('/')
            || path.as_str().starts_with("../")
            || path.as_str().contains("/../")
        {
            report.issues.push(V8ValidationIssue {
                code: "v8.invalid_scope",
                field: "transition.expected_output_paths",
                message: "path must be repository-relative".into(),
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
    if element.repo_relative_path.as_ref().is_some_and(|path| {
        path.as_str().starts_with('/')
            || path.as_str().starts_with("../")
            || path.as_str().contains("/../")
    }) {
        report.issues.push(V8ValidationIssue {
            code: "v8.invalid_scope",
            field: "repo_relative_path",
            message: "repository path must be repository-relative".into(),
        });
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
        check_identity(path, "match.repo_relative_path", &mut report);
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
    if view.roots.len() > MAX_V8_ROOTS {
        report.issues.push(V8ValidationIssue {
            code: "v8.bound_exceeded",
            field: "roots",
            message: format!("root count exceeds {MAX_V8_ROOTS}"),
        });
    }
    for root in &view.roots {
        check_identity(&root.root_id, "roots.root_id", &mut report);
        if let Some(element_id) = &root.element_id {
            check_identity(element_id, "roots.element_id", &mut report);
        }
    }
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
        if truncation.returned > MAX_V8_ELEMENTS || truncation.total > MAX_V8_ELEMENTS {
            report.issues.push(V8ValidationIssue {
                code: "v8.bound_exceeded",
                field: "truncation",
                message: format!("truncation count exceeds {MAX_V8_ELEMENTS}"),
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
        check_identity(path, "candidates.repo_relative_path", &mut report);
        if path.as_str().starts_with('/')
            || path.as_str().starts_with("../")
            || path.as_str().contains("/../")
        {
            report.issues.push(V8ValidationIssue {
                code: "v8.invalid_scope",
                field: "candidates.repo_relative_path",
                message: "candidate path must be repository-relative".into(),
            });
        }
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
    if let Some(revision_id) = &result.intent_revision_id {
        check_identity(revision_id, "intent_revision_id", &mut report);
    }
    if matches!(
        result.intent_version_status,
        IntentVersionStatus::WorkingPinned
            | IntentVersionStatus::ProposedPinned
            | IntentVersionStatus::AcceptedPinned
            | IntentVersionStatus::HistoricalPinned
    ) {
        if result.intent_revision_id.is_none() {
            report.issues.push(V8ValidationIssue {
                code: "v8.missing_pinned_identity",
                field: "intent_revision_id",
                message: "pinned results require an exact revision identity".into(),
            });
        }
        if result.intent_content_witness.is_none() {
            report.issues.push(V8ValidationIssue {
                code: "v8.missing_pinned_witness",
                field: "intent_content_witness",
                message: "pinned results require an exact content witness".into(),
            });
        }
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

    #[test]
    fn v8_element_round_trips_and_validates() {
        let value = element();
        let encoded = serde_json::to_string(&value).unwrap();
        let decoded: V8IntentElement = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, value);
        assert!(validate_v8_intent_element(&decoded).is_valid());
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
    }

    #[test]
    fn normative_result_fixture_decodes_with_compact_evidence() {
        let fixture = r#"{
          "schema_version": "elements.correspondence-result/8.0",
          "intent_element_id": "intent:account-service",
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
        assert_eq!(result.intent_revision_id, None);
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
                elements: vec![element()],
                scope: IntentScope::default(),
            }],
            elements: vec![element()],
            conflicts: vec![IntentViewConflict {
                kind: IntentViewConflictKind::DuplicateIdentity,
                identity: identity("intent:service"),
                source_ids: vec![identity("source:working")],
                message: "example conflict".into(),
            }],
            roots: vec![V8ViewRoot {
                root_id: identity("virtual-root:1"),
                origin: RootOrigin::Virtual,
                element_id: None,
            }],
            scope: Some(IntentScope::default()),
            view_witness: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                .into(),
            truncation: Some(V8ViewTruncation {
                truncated: false,
                returned: 1,
                total: 1,
            }),
        };
        let encoded = serde_json::to_string(&view).unwrap();
        assert_eq!(decode_v8_intent_view(&encoded).unwrap(), view);
        assert!(validate_v8_intent_view(&view).is_valid());
    }
}
