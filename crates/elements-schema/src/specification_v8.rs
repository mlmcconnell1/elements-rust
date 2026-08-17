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
pub const V8_SCHEMA_MANIFEST_VERSION: &str = "elements.schema-manifest/8.0";

pub const MAX_V8_ELEMENTS: usize = 4_096;
pub const MAX_V8_SOURCES: usize = 128;
pub const MAX_V8_CONFLICTS: usize = 512;
pub const MAX_V8_CANDIDATES: usize = 128;
pub const MAX_V8_SCOPES: usize = 128;
pub const MAX_V8_SELECTOR_VALUES: usize = 128;
pub const MAX_V8_STRING_BYTES: usize = 16 * 1024;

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

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardrailPolicy {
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
    pub policy: GuardrailPolicy,
    /// Stable advertised profile which interpreted the structured policy.
    #[serde(default = "default_guardrail_profile")]
    pub policy_profile: V6Identity,
    pub reason: String,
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

fn check_scope(scope: &IntentScope, report: &mut V8ValidationReport) {
    if scope.element_ids.len() > MAX_V8_SCOPES || scope.path_patterns.len() > MAX_V8_SCOPES {
        report.issues.push(V8ValidationIssue {
            code: "v8.bound_exceeded",
            field: "scope",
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
    check_identity(&element.kind, "kind", &mut report);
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
    check_scope(&element.scope, &mut report);
    if let Some(selector) = &element.selector {
        let count = selector.element_kinds.len()
            + selector.path_patterns.len()
            + selector.languages.len()
            + selector.tags.len();
        if count > MAX_V8_SELECTOR_VALUES {
            report.issues.push(V8ValidationIssue {
                code: "v8.bound_exceeded",
                field: "selector",
                message: format!("selector exceeds {MAX_V8_SELECTOR_VALUES} values"),
            });
        }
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
    if let IntentVersionSelection::Pinned { revision_id, .. } = &planned.intent_version {
        check_identity(revision_id, "intent_version.revision_id", &mut report);
    }
    if let Some(selector) = &planned.match_expectation.selector {
        let count = selector.element_kinds.len()
            + selector.path_patterns.len()
            + selector.languages.len()
            + selector.tags.len();
        if count > MAX_V8_SELECTOR_VALUES {
            report.issues.push(V8ValidationIssue {
                code: "v8.bound_exceeded",
                field: "match.selector",
                message: format!("selector exceeds {MAX_V8_SELECTOR_VALUES} values"),
            });
        }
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
    if view.sources.len() > MAX_V8_SOURCES {
        report.issues.push(V8ValidationIssue {
            code: "v8.bound_exceeded",
            field: "sources",
            message: format!("source count exceeds {MAX_V8_SOURCES}"),
        });
    }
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
    check_identity(
        &result.guardrail.policy_profile,
        "guardrail.policy_profile",
        &mut report,
    );
    if result.candidates.len() > MAX_V8_CANDIDATES {
        report.issues.push(V8ValidationIssue {
            code: "v8.bound_exceeded",
            field: "candidates",
            message: format!("candidate count exceeds {MAX_V8_CANDIDATES}"),
        });
    }
    for candidate in &result.candidates {
        check_identity(&candidate.element_id, "candidates.element_id", &mut report);
        if let Some(revision) = &candidate.revision_id {
            check_identity(revision, "candidates.revision_id", &mut report);
        }
        if let Some(path) = &candidate.repo_relative_path {
            check_identity(path, "candidates.repo_relative_path", &mut report);
        }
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

    #[test]
    fn every_recommended_v8_enum_value_round_trips() {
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
    }
}
