use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    DependencyKind, PolicyEnforcement, ProjectId, Provenance, SemanticLocator, Severity,
    SourceTrace,
};

/// Current version of the language-neutral architecture intent stream.
pub const INTENT_SCHEMA_VERSION: &str = "1.1";
pub const LEGACY_INTENT_SCHEMA_VERSION: &str = "1.0";
/// Namespaced Elements intent representation aligned with system specification v4.
pub const V4_INTENT_SCHEMA_VERSION: &str = "elements.intent/2.0";
/// Revisioned planned-architecture representation aligned with system specification v5.
pub const V5_INTENT_SCHEMA_VERSION: &str = "elements.intent/3.0";
/// Multi-application system specification witnessed by legacy v4 migration.
pub const V4_SYSTEM_SPEC_VERSION: &str = "4.0";
/// Current multi-application system specification implemented by Elements.
pub const SYSTEM_SPEC_VERSION: &str = "5.0";

/// Exact source witness retained on every migrated architecture-intent record.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IntentMigrationWitness {
    pub system_spec_version: String,
    pub source_schema_version: String,
    pub source_sequence: usize,
    pub source_record_digest: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IntentRecordType {
    IntendedBoundary,
    RelationshipRule,
    Layer,
    Ownership,
    Applicability,
    PlannedElement,
    PlannedRelationship,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PlannedSpecificity {
    Conceptual,
    Capability,
    Package,
    File,
    Function,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IntentLifecycle {
    Proposed,
    Accepted,
    Deferred,
    Withdrawn,
    NotApplicable,
    Superseded,
}

#[derive(
    Clone, Copy, Debug, Default, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize,
)]
#[serde(rename_all = "snake_case")]
pub enum RealizationExpectation {
    #[default]
    Unspecified,
    Expected,
    Composed,
    NotApplicable,
}

/// Whether a planned Element has a direct primary observed counterpart or is
/// realized exclusively through planned children.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PlannedElementKind {
    Concrete,
    Composed,
}

/// The one primary discovery mechanism declared by a concrete planned Element.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "mechanism", rename_all = "snake_case", deny_unknown_fields)]
pub enum PrimaryRealizationDeclaration {
    ElementId { element_id: String },
    SemanticLocator { semantic_locator: SemanticLocator },
    Selector { selector: IntentSelector },
}

/// Prospective work roles owned by Elements. These breadcrumbs never establish
/// realization, conformance, Bead validity, or Goal fulfillment.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RealizationWorkRole {
    Realize,
    Revise,
    Verify,
    Investigate,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RealizationWorkReference {
    pub bead_ref: crate::BeadReference,
    pub role: RealizationWorkRole,
    pub rationale: String,
    pub provenance: Provenance,
    pub recorded_at: String,
}

/// Explicit retained decision for a plan that no longer expects an observed
/// realization or has been semantically replaced.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PlannedLifecycleDecisionKind {
    Withdrawal,
    NotApplicable,
    Replacement,
    Supersession,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PlannedLifecycleDecision {
    pub kind: PlannedLifecycleDecisionKind,
    pub rationale: String,
    pub provenance: Provenance,
    pub recorded_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replacement_id: Option<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PlannedRelationshipKind {
    DependsOn,
    Implements,
    CallsInto,
    InheritsFrom,
    GeneratedFrom,
    Inferred,
}

#[derive(
    Clone, Copy, Debug, Default, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize,
)]
#[serde(rename_all = "snake_case")]
pub enum MappingRequirement {
    #[default]
    Required,
    Supporting,
}

#[derive(
    Clone, Copy, Debug, Default, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize,
)]
#[serde(rename_all = "snake_case")]
pub enum MappingCardinality {
    #[default]
    One,
    OneOrMore,
    ZeroOrOne,
    Any,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RelationshipDisposition {
    Allowed,
    Forbidden,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct IntentCommon {
    pub schema_version: String,
    pub record_type: IntentRecordType,
    pub id: String,
    pub provenance: Provenance,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<SourceTrace>,
    /// Stable logical project identity required by the v4-conformant representation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<ProjectId>,
    /// Recoverable exact source witness required by migrated records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub migration: Option<IntentMigrationWitness>,
}

/// A deterministic selector over observed architecture elements.
///
/// Multiple populated fields are conjunctive; values within one field are
/// alternatives. Empty selectors are rejected so intent never silently applies
/// to the entire repository.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IntentSelector {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub element_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kinds: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub path_globs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub languages: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub layers: Vec<String>,
}

impl IntentSelector {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.element_ids.is_empty()
            && self.kinds.is_empty()
            && self.path_globs.is_empty()
            && self.languages.is_empty()
            && self.tags.is_empty()
            && self.layers.is_empty()
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct IntendedBoundary {
    #[serde(flatten)]
    pub common: IntentCommon,
    pub boundary: IntentSelector,
    pub members: IntentSelector,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    #[serde(flatten)]
    pub extensions: BTreeMap<String, Value>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct RelationshipRule {
    #[serde(flatten)]
    pub common: IntentCommon,
    pub disposition: RelationshipDisposition,
    pub sources: IntentSelector,
    pub targets: IntentSelector,
    pub relationship_kinds: Vec<DependencyKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enforcement: Option<PolicyEnforcement>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub rationale: String,
    #[serde(flatten)]
    pub extensions: BTreeMap<String, Value>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct LayerIntent {
    #[serde(flatten)]
    pub common: IntentCommon,
    pub name: String,
    pub rank: i32,
    pub members: IntentSelector,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    #[serde(flatten)]
    pub extensions: BTreeMap<String, Value>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct OwnershipIntent {
    #[serde(flatten)]
    pub common: IntentCommon,
    pub subject: IntentSelector,
    pub owners: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub responsibility: String,
    #[serde(flatten)]
    pub extensions: BTreeMap<String, Value>,
}

/// Conditions controlling whether other intent records apply to a run.
/// Empty condition lists mean the referenced records are universally applicable.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ApplicabilityIntent {
    #[serde(flatten)]
    pub common: IntentCommon,
    pub intent_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub repositories: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub branches: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub profiles: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub environments: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
    #[serde(flatten)]
    pub extensions: BTreeMap<String, Value>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ObservedMapping {
    pub id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub element_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub semantic_locators: Vec<SemanticLocator>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selector: Option<IntentSelector>,
    #[serde(default)]
    pub requirement: MappingRequirement,
    #[serde(default)]
    pub cardinality: MappingCardinality,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub rationale: String,
}

/// Additional observed implementation evidence that is never a primary
/// counterpart and therefore may overlap across planned Elements.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SupportingObservedEvidence {
    pub id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub element_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub semantic_locators: Vec<SemanticLocator>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selector: Option<IntentSelector>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub rationale: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct PlannedElement {
    #[serde(flatten)]
    pub common: IntentCommon,
    /// Stable living identity targeted by Goals. For v5 records `common.id`
    /// identifies this exact retained revision instead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub planned_element_id: Option<String>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub revision: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub content_witness: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub recorded_at: String,
    pub name: String,
    pub specificity: PlannedSpecificity,
    pub lifecycle: IntentLifecycle,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan_kind: Option<PlannedElementKind>,
    #[serde(default)]
    pub realization: RealizationExpectation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_realization: Option<PrimaryRealizationDeclaration>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub realization_binding_revision_id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub supporting_observed_evidence: Vec<SupportingObservedEvidence>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub realization_work_refs: Vec<RealizationWorkReference>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lifecycle_decision: Option<PlannedLifecycleDecision>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mappings: Vec<ObservedMapping>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub supersedes: Vec<String>,
    #[serde(flatten)]
    pub extensions: BTreeMap<String, Value>,
}

impl PlannedElement {
    /// Returns the stable living identity used by planning references.
    #[must_use]
    pub fn stable_id(&self) -> &str {
        self.planned_element_id
            .as_deref()
            .unwrap_or(self.common.id.as_str())
    }

    /// Reports whether this is a retained Specification 5.0 revision record.
    #[must_use]
    pub fn is_v5(&self) -> bool {
        self.common.schema_version == V5_INTENT_SCHEMA_VERSION
    }
}

// Serde's `skip_serializing_if` callback receives the field by reference.
#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_zero_u64(value: &u64) -> bool {
    *value == 0
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct PlannedRelationship {
    #[serde(flatten)]
    pub common: IntentCommon,
    pub source_id: String,
    pub target_id: String,
    pub kind: PlannedRelationshipKind,
    pub lifecycle: IntentLifecycle,
    #[serde(default)]
    pub realization: RealizationExpectation,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub observed_kinds: Vec<DependencyKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enforcement: Option<PolicyEnforcement>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub rationale: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub supersedes: Vec<String>,
    #[serde(flatten)]
    pub extensions: BTreeMap<String, Value>,
}

#[derive(Clone, Debug, PartialEq)]
// Keep record variants directly addressable: boxing only the larger v5 planned
// record would impose an unrelated API break on every intent consumer.
#[allow(clippy::large_enum_variant)]
pub enum IntentRecord {
    IntendedBoundary(IntendedBoundary),
    RelationshipRule(RelationshipRule),
    Layer(LayerIntent),
    Ownership(OwnershipIntent),
    Applicability(ApplicabilityIntent),
    PlannedElement(PlannedElement),
    PlannedRelationship(PlannedRelationship),
}

#[derive(Deserialize)]
struct IntentEnvelope {
    record_type: IntentRecordType,
}

impl<'de> Deserialize<'de> for IntentRecord {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de::Error as _;
        let value = Value::deserialize(deserializer)?;
        let envelope: IntentEnvelope =
            serde_json::from_value(value.clone()).map_err(D::Error::custom)?;
        macro_rules! decode {
            ($variant:ident, $ty:ty) => {
                Self::$variant(serde_json::from_value::<$ty>(value).map_err(D::Error::custom)?)
            };
        }
        Ok(match envelope.record_type {
            IntentRecordType::IntendedBoundary => decode!(IntendedBoundary, IntendedBoundary),
            IntentRecordType::RelationshipRule => decode!(RelationshipRule, RelationshipRule),
            IntentRecordType::Layer => decode!(Layer, LayerIntent),
            IntentRecordType::Ownership => decode!(Ownership, OwnershipIntent),
            IntentRecordType::Applicability => decode!(Applicability, ApplicabilityIntent),
            IntentRecordType::PlannedElement => decode!(PlannedElement, PlannedElement),
            IntentRecordType::PlannedRelationship => {
                decode!(PlannedRelationship, PlannedRelationship)
            }
        })
    }
}

impl Serialize for IntentRecord {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self {
            Self::IntendedBoundary(value) => value.serialize(serializer),
            Self::RelationshipRule(value) => value.serialize(serializer),
            Self::Layer(value) => value.serialize(serializer),
            Self::Ownership(value) => value.serialize(serializer),
            Self::Applicability(value) => value.serialize(serializer),
            Self::PlannedElement(value) => value.serialize(serializer),
            Self::PlannedRelationship(value) => value.serialize(serializer),
        }
    }
}

impl IntentRecord {
    #[must_use]
    pub const fn record_type(&self) -> IntentRecordType {
        match self {
            Self::IntendedBoundary(_) => IntentRecordType::IntendedBoundary,
            Self::RelationshipRule(_) => IntentRecordType::RelationshipRule,
            Self::Layer(_) => IntentRecordType::Layer,
            Self::Ownership(_) => IntentRecordType::Ownership,
            Self::Applicability(_) => IntentRecordType::Applicability,
            Self::PlannedElement(_) => IntentRecordType::PlannedElement,
            Self::PlannedRelationship(_) => IntentRecordType::PlannedRelationship,
        }
    }

    #[must_use]
    pub fn common(&self) -> &IntentCommon {
        match self {
            Self::IntendedBoundary(value) => &value.common,
            Self::RelationshipRule(value) => &value.common,
            Self::Layer(value) => &value.common,
            Self::Ownership(value) => &value.common,
            Self::Applicability(value) => &value.common,
            Self::PlannedElement(value) => &value.common,
            Self::PlannedRelationship(value) => &value.common,
        }
    }

    /// Returns the shared fields for an in-process authoritative transformation.
    #[must_use]
    pub fn common_mut(&mut self) -> &mut IntentCommon {
        match self {
            Self::IntendedBoundary(value) => &mut value.common,
            Self::RelationshipRule(value) => &mut value.common,
            Self::Layer(value) => &mut value.common,
            Self::Ownership(value) => &mut value.common,
            Self::Applicability(value) => &mut value.common,
            Self::PlannedElement(value) => &mut value.common,
            Self::PlannedRelationship(value) => &mut value.common,
        }
    }

    fn extensions(&self) -> &BTreeMap<String, Value> {
        match self {
            Self::IntendedBoundary(value) => &value.extensions,
            Self::RelationshipRule(value) => &value.extensions,
            Self::Layer(value) => &value.extensions,
            Self::Ownership(value) => &value.extensions,
            Self::Applicability(value) => &value.extensions,
            Self::PlannedElement(value) => &value.extensions,
            Self::PlannedRelationship(value) => &value.extensions,
        }
    }

    #[must_use]
    pub fn validate(&self) -> IntentValidationResult {
        validate_intent_record(self)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IntentValidationIssue {
    pub severity: Severity,
    pub record_type: IntentRecordType,
    pub record_id: String,
    pub field: String,
    pub message: String,
}

impl std::fmt::Display for IntentValidationIssue {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{:?} {}: {}: {}",
            self.record_type, self.record_id, self.field, self.message
        )
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct IntentValidationResult {
    pub issues: Vec<IntentValidationIssue>,
}

impl IntentValidationResult {
    #[must_use]
    pub fn has_errors(&self) -> bool {
        self.issues
            .iter()
            .any(|issue| issue.severity == Severity::Error)
    }

    fn error(&mut self, common: &IntentCommon, field: &str, message: impl Into<String>) {
        self.issues.push(IntentValidationIssue {
            severity: Severity::Error,
            record_type: common.record_type,
            record_id: common.id.clone(),
            field: field.into(),
            message: message.into(),
        });
    }
}

fn validate_common(
    result: &mut IntentValidationResult,
    common: &IntentCommon,
    expected: IntentRecordType,
) {
    if common.record_type != expected {
        result.error(common, "record_type", format!("must be {expected:?}"));
    }
    if common.schema_version != INTENT_SCHEMA_VERSION
        && common.schema_version != LEGACY_INTENT_SCHEMA_VERSION
        && common.schema_version != V4_INTENT_SCHEMA_VERSION
        && common.schema_version != V5_INTENT_SCHEMA_VERSION
    {
        result.error(
            common,
            "schema_version",
            format!(
                "unsupported version {:?}; supported versions are {LEGACY_INTENT_SCHEMA_VERSION:?}, {INTENT_SCHEMA_VERSION:?}, {V4_INTENT_SCHEMA_VERSION:?}, and {V5_INTENT_SCHEMA_VERSION:?}",
                common.schema_version
            ),
        );
    }
    if common.id.trim().is_empty() {
        result.error(common, "id", "is required");
    }
    if !matches!(
        common.provenance,
        Provenance::Declared | Provenance::Imported
    ) {
        result.error(common, "provenance", "intent must be declared or imported");
    }
    if let Some(confidence) = common.confidence
        && (!(0.0..=1.0).contains(&confidence) || !confidence.is_finite())
    {
        result.error(common, "confidence", "must be finite and in [0.0, 1.0]");
    }
    if let Some(source) = &common.source
        && source.line_end != 0
        && source.line_start > source.line_end
    {
        result.error(
            common,
            "source.line_end",
            "must not precede source.line_start",
        );
    }
    validate_v4_metadata(result, common);
}

fn validate_planned_common(result: &mut IntentValidationResult, common: &IntentCommon) {
    if common.schema_version != INTENT_SCHEMA_VERSION
        && common.schema_version != V4_INTENT_SCHEMA_VERSION
        && common.schema_version != V5_INTENT_SCHEMA_VERSION
    {
        result.error(
            common,
            "schema_version",
            format!(
                "planned records require version {INTENT_SCHEMA_VERSION:?}, {V4_INTENT_SCHEMA_VERSION:?}, or {V5_INTENT_SCHEMA_VERSION:?}"
            ),
        );
    }
}

fn validate_v4_metadata(result: &mut IntentValidationResult, common: &IntentCommon) {
    if common.schema_version == V4_INTENT_SCHEMA_VERSION {
        if common.project_id.is_none() {
            result.error(common, "project_id", "is required for v4 intent");
        }
        if let Some(migration) = &common.migration {
            if migration.system_spec_version != V4_SYSTEM_SPEC_VERSION {
                result.error(
                    common,
                    "migration.system_spec_version",
                    format!("must be {V4_SYSTEM_SPEC_VERSION:?}"),
                );
            }
            if migration.source_schema_version != INTENT_SCHEMA_VERSION {
                result.error(
                    common,
                    "migration.source_schema_version",
                    format!("must be {INTENT_SCHEMA_VERSION:?}"),
                );
            }
            if migration.source_sequence == 0 {
                result.error(
                    common,
                    "migration.source_sequence",
                    "must be greater than zero",
                );
            }
            if !migration.source_record_digest.starts_with("sha256:")
                || migration.source_record_digest.len() != 71
            {
                result.error(
                    common,
                    "migration.source_record_digest",
                    "must be a sha256 content digest",
                );
            }
        }
    } else if common.schema_version == V5_INTENT_SCHEMA_VERSION {
        if common.project_id.is_none() {
            result.error(common, "project_id", "is required for v5 intent");
        }
        if let Some(migration) = &common.migration {
            if migration.system_spec_version != SYSTEM_SPEC_VERSION {
                result.error(
                    common,
                    "migration.system_spec_version",
                    format!("must be {SYSTEM_SPEC_VERSION:?}"),
                );
            }
            if migration.source_schema_version != V4_INTENT_SCHEMA_VERSION {
                result.error(
                    common,
                    "migration.source_schema_version",
                    format!("must be {V4_INTENT_SCHEMA_VERSION:?}"),
                );
            }
            if migration.source_sequence == 0 {
                result.error(
                    common,
                    "migration.source_sequence",
                    "must be greater than zero",
                );
            }
            if !valid_sha256(&migration.source_record_digest) {
                result.error(
                    common,
                    "migration.source_record_digest",
                    "must be a sha256 content digest",
                );
            }
        }
    } else if common.project_id.is_some() || common.migration.is_some() {
        result.error(
            common,
            "project_id",
            "v4 project and migration metadata require the v4 intent schema",
        );
    }
}

fn valid_sha256(value: &str) -> bool {
    value.starts_with("sha256:")
        && value.len() == 71
        && value[7..].bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn validate_nonblank_unique(
    result: &mut IntentValidationResult,
    common: &IntentCommon,
    field: &str,
    values: &[String],
) {
    if values.iter().any(|value| value.trim().is_empty()) {
        result.error(common, field, "must not contain blank values");
    }
    if values.iter().collect::<BTreeSet<_>>().len() != values.len() {
        result.error(common, field, "must not contain duplicates");
    }
}

fn validate_mapping(
    result: &mut IntentValidationResult,
    common: &IntentCommon,
    index: usize,
    mapping: &ObservedMapping,
) {
    let field = format!("mappings[{index}]");
    if mapping.id.trim().is_empty() {
        result.error(common, &format!("{field}.id"), "is required");
    }
    let mechanisms = usize::from(!mapping.element_ids.is_empty())
        + usize::from(!mapping.semantic_locators.is_empty())
        + usize::from(mapping.selector.is_some());
    if mechanisms != 1 {
        result.error(
            common,
            &field,
            "must specify exactly one of element_ids, semantic_locators, or selector",
        );
    }
    validate_nonblank_unique(
        result,
        common,
        &format!("{field}.element_ids"),
        &mapping.element_ids,
    );
    if let Some(selector) = &mapping.selector {
        validate_selector(result, common, &format!("{field}.selector"), selector);
    }
    for (locator_index, locator) in mapping.semantic_locators.iter().enumerate() {
        if locator.kind.trim().is_empty() || locator.language.trim().is_empty() {
            result.error(
                common,
                &format!("{field}.semantic_locators[{locator_index}]"),
                "kind and language are required",
            );
        }
        if locator.package_path.trim().is_empty()
            && locator.qualified_name.trim().is_empty()
            && locator.repo_relative_path.trim().is_empty()
            && locator.module_path.trim().is_empty()
        {
            result.error(
                common,
                &format!("{field}.semantic_locators[{locator_index}]"),
                "must include a package, qualified name, repository path, or module path",
            );
        }
    }
}

fn validate_selector(
    result: &mut IntentValidationResult,
    common: &IntentCommon,
    field: &str,
    selector: &IntentSelector,
) {
    if selector.is_empty() {
        result.error(common, field, "must select at least one element");
    }
    for (name, values) in [
        ("element_ids", &selector.element_ids),
        ("kinds", &selector.kinds),
        ("path_globs", &selector.path_globs),
        ("languages", &selector.languages),
        ("tags", &selector.tags),
        ("layers", &selector.layers),
    ] {
        if values.iter().any(|value| value.trim().is_empty()) {
            result.error(
                common,
                &format!("{field}.{name}"),
                "must not contain blank values",
            );
        }
        let unique = values.iter().collect::<BTreeSet<_>>();
        if unique.len() != values.len() {
            result.error(
                common,
                &format!("{field}.{name}"),
                "must not contain duplicates",
            );
        }
    }
}

#[must_use]
#[allow(clippy::too_many_lines)] // one exhaustive validator keeps every record variant aligned
pub fn validate_intent_record(record: &IntentRecord) -> IntentValidationResult {
    let mut result = IntentValidationResult::default();
    match record {
        IntentRecord::IntendedBoundary(value) => {
            validate_common(
                &mut result,
                &value.common,
                IntentRecordType::IntendedBoundary,
            );
            validate_selector(&mut result, &value.common, "boundary", &value.boundary);
            validate_selector(&mut result, &value.common, "members", &value.members);
        }
        IntentRecord::RelationshipRule(value) => {
            validate_common(
                &mut result,
                &value.common,
                IntentRecordType::RelationshipRule,
            );
            validate_selector(&mut result, &value.common, "sources", &value.sources);
            validate_selector(&mut result, &value.common, "targets", &value.targets);
            if value.relationship_kinds.is_empty() {
                result.error(&value.common, "relationship_kinds", "is required");
            }
            if value
                .relationship_kinds
                .iter()
                .collect::<BTreeSet<_>>()
                .len()
                != value.relationship_kinds.len()
            {
                result.error(
                    &value.common,
                    "relationship_kinds",
                    "must not contain duplicates",
                );
            }
        }
        IntentRecord::Layer(value) => {
            validate_common(&mut result, &value.common, IntentRecordType::Layer);
            if value.name.trim().is_empty() {
                result.error(&value.common, "name", "is required");
            }
            validate_selector(&mut result, &value.common, "members", &value.members);
            if !value.members.layers.is_empty() {
                result.error(
                    &value.common,
                    "members.layers",
                    "layer membership must not depend recursively on a layer",
                );
            }
        }
        IntentRecord::Ownership(value) => {
            validate_common(&mut result, &value.common, IntentRecordType::Ownership);
            validate_selector(&mut result, &value.common, "subject", &value.subject);
            if value.owners.is_empty() || value.owners.iter().any(|owner| owner.trim().is_empty()) {
                result.error(
                    &value.common,
                    "owners",
                    "must contain at least one non-blank owner",
                );
            }
            if value.owners.iter().collect::<BTreeSet<_>>().len() != value.owners.len() {
                result.error(&value.common, "owners", "must not contain duplicates");
            }
        }
        IntentRecord::Applicability(value) => {
            validate_common(&mut result, &value.common, IntentRecordType::Applicability);
            if value.intent_ids.is_empty() || value.intent_ids.iter().any(|id| id.trim().is_empty())
            {
                result.error(
                    &value.common,
                    "intent_ids",
                    "must contain at least one non-blank intent ID",
                );
            }
            for (field, values) in [
                ("repositories", &value.repositories),
                ("branches", &value.branches),
                ("profiles", &value.profiles),
                ("environments", &value.environments),
            ] {
                if values.iter().any(|entry| entry.trim().is_empty()) {
                    result.error(&value.common, field, "must not contain blank values");
                }
            }
        }
        IntentRecord::PlannedElement(value) => {
            validate_common(&mut result, &value.common, IntentRecordType::PlannedElement);
            validate_planned_common(&mut result, &value.common);
            if value.name.trim().is_empty() {
                result.error(&value.common, "name", "is required");
            }
            if value
                .parent_id
                .as_ref()
                .is_some_and(|parent| parent.trim().is_empty())
            {
                result.error(&value.common, "parent_id", "must not be blank");
            }
            let mapping_ids = value
                .mappings
                .iter()
                .map(|mapping| mapping.id.as_str())
                .collect::<BTreeSet<_>>();
            if mapping_ids.len() != value.mappings.len() {
                result.error(&value.common, "mappings.id", "must not contain duplicates");
            }
            for (index, mapping) in value.mappings.iter().enumerate() {
                validate_mapping(&mut result, &value.common, index, mapping);
            }
            if value.is_v5() {
                validate_v5_planned_element(&mut result, value);
            } else if value.planned_element_id.is_some()
                || value.revision != 0
                || !value.content_witness.is_empty()
                || !value.recorded_at.is_empty()
                || value.plan_kind.is_some()
                || value.primary_realization.is_some()
                || !value.realization_binding_revision_id.is_empty()
                || !value.supporting_observed_evidence.is_empty()
                || !value.realization_work_refs.is_empty()
                || value.lifecycle_decision.is_some()
            {
                result.error(
                    &value.common,
                    "planned_element_id",
                    "revisioned planning fields require the v5 intent schema",
                );
            }
            if value.realization == RealizationExpectation::Composed && !value.mappings.is_empty() {
                result.error(
                    &value.common,
                    "mappings",
                    "composed realization is derived from child Elements and must not declare direct mappings",
                );
            }
            validate_nonblank_unique(&mut result, &value.common, "supersedes", &value.supersedes);
            if value.realization != RealizationExpectation::Expected
                && value
                    .mappings
                    .iter()
                    .any(|mapping| mapping.requirement == MappingRequirement::Required)
            {
                result.error(
                    &value.common,
                    "mappings.requirement",
                    "required mappings require realization expected",
                );
            }
        }
        IntentRecord::PlannedRelationship(value) => {
            validate_common(
                &mut result,
                &value.common,
                IntentRecordType::PlannedRelationship,
            );
            validate_planned_common(&mut result, &value.common);
            if value.source_id.trim().is_empty() {
                result.error(&value.common, "source_id", "is required");
            }
            if value.target_id.trim().is_empty() {
                result.error(&value.common, "target_id", "is required");
            }
            if value.source_id == value.target_id {
                result.error(&value.common, "target_id", "must differ from source_id");
            }
            if value.observed_kinds.iter().collect::<BTreeSet<_>>().len()
                != value.observed_kinds.len()
            {
                result.error(
                    &value.common,
                    "observed_kinds",
                    "must not contain duplicates",
                );
            }
            if value.realization == RealizationExpectation::Expected
                && value.observed_kinds.is_empty()
            {
                result.error(
                    &value.common,
                    "observed_kinds",
                    "is required when realization is expected",
                );
            }
            if value.realization == RealizationExpectation::Composed {
                result.error(
                    &value.common,
                    "realization",
                    "composed realization is valid only for planned elements",
                );
            }
            validate_nonblank_unique(&mut result, &value.common, "supersedes", &value.supersedes);
        }
    }
    validate_authority_extensions(
        &mut result,
        record.common(),
        "extensions",
        record.extensions(),
    );
    result
}

fn validate_v5_planned_element(result: &mut IntentValidationResult, value: &PlannedElement) {
    let common = &value.common;
    let stable_id = value.planned_element_id.as_deref().unwrap_or_default();
    if stable_id.trim().is_empty() {
        result.error(common, "planned_element_id", "is required for v5 intent");
    } else if stable_id == common.id {
        result.error(
            common,
            "planned_element_id",
            "stable identity must differ from the retained revision ID",
        );
    }
    if value.revision == 0 {
        result.error(common, "revision", "must be greater than zero");
    }
    if !valid_sha256(&value.content_witness) {
        result.error(common, "content_witness", "must be a sha256 content digest");
    }
    if value.recorded_at.trim().is_empty() {
        result.error(common, "recorded_at", "is required");
    }
    if !value.mappings.is_empty() {
        result.error(
            common,
            "mappings",
            "legacy mappings are migration input and must not be persisted as v5 primary realization",
        );
    }

    match value.plan_kind {
        Some(PlannedElementKind::Concrete) => {
            if value.realization != RealizationExpectation::Expected {
                result.error(
                    common,
                    "realization",
                    "concrete v5 plans require realization expected",
                );
            }
            if value.primary_realization.is_none()
                && !matches!(
                    value.lifecycle,
                    IntentLifecycle::Withdrawn
                        | IntentLifecycle::NotApplicable
                        | IntentLifecycle::Superseded
                )
            {
                result.error(
                    common,
                    "primary_realization",
                    "concrete plans require exactly one primary realization mechanism",
                );
            }
        }
        Some(PlannedElementKind::Composed) => {
            if value.realization != RealizationExpectation::Composed {
                result.error(
                    common,
                    "realization",
                    "composed v5 plans require realization composed",
                );
            }
            if value.primary_realization.is_some()
                || !value.realization_binding_revision_id.is_empty()
            {
                result.error(
                    common,
                    "primary_realization",
                    "composed plans must not declare a direct observed counterpart",
                );
            }
        }
        None => result.error(common, "plan_kind", "is required for v5 intent"),
    }

    if let Some(primary) = &value.primary_realization {
        validate_primary_declaration(result, common, primary);
        if value.realization_binding_revision_id.trim().is_empty() {
            result.error(
                common,
                "realization_binding_revision_id",
                "is required with a primary realization declaration",
            );
        }
    } else if !value.realization_binding_revision_id.is_empty() {
        result.error(
            common,
            "realization_binding_revision_id",
            "requires a primary realization declaration",
        );
    }

    validate_supporting_evidence_set(result, value);
    validate_work_references(result, common, &value.realization_work_refs);
    validate_lifecycle_decision(result, value);
}

fn validate_supporting_evidence_set(result: &mut IntentValidationResult, value: &PlannedElement) {
    let evidence_ids = value
        .supporting_observed_evidence
        .iter()
        .map(|evidence| evidence.id.as_str())
        .collect::<BTreeSet<_>>();
    if evidence_ids.len() != value.supporting_observed_evidence.len() {
        result.error(
            &value.common,
            "supporting_observed_evidence.id",
            "must not contain duplicates",
        );
    }
    for (index, evidence) in value.supporting_observed_evidence.iter().enumerate() {
        validate_supporting_evidence(result, &value.common, index, evidence);
    }
}

fn validate_primary_declaration(
    result: &mut IntentValidationResult,
    common: &IntentCommon,
    primary: &PrimaryRealizationDeclaration,
) {
    match primary {
        PrimaryRealizationDeclaration::ElementId { element_id } => {
            if element_id.trim().is_empty() {
                result.error(common, "primary_realization.element_id", "is required");
            }
        }
        PrimaryRealizationDeclaration::SemanticLocator { semantic_locator } => {
            validate_semantic_locator(
                result,
                common,
                "primary_realization.semantic_locator",
                semantic_locator,
            );
        }
        PrimaryRealizationDeclaration::Selector { selector } => {
            validate_selector(result, common, "primary_realization.selector", selector);
        }
    }
}

fn validate_supporting_evidence(
    result: &mut IntentValidationResult,
    common: &IntentCommon,
    index: usize,
    evidence: &SupportingObservedEvidence,
) {
    let field = format!("supporting_observed_evidence[{index}]");
    if evidence.id.trim().is_empty() {
        result.error(common, &format!("{field}.id"), "is required");
    }
    let mechanisms = usize::from(!evidence.element_ids.is_empty())
        + usize::from(!evidence.semantic_locators.is_empty())
        + usize::from(evidence.selector.is_some());
    if mechanisms != 1 {
        result.error(
            common,
            &field,
            "must specify exactly one of element_ids, semantic_locators, or selector",
        );
    }
    validate_nonblank_unique(
        result,
        common,
        &format!("{field}.element_ids"),
        &evidence.element_ids,
    );
    for (locator_index, locator) in evidence.semantic_locators.iter().enumerate() {
        validate_semantic_locator(
            result,
            common,
            &format!("{field}.semantic_locators[{locator_index}]"),
            locator,
        );
    }
    if let Some(selector) = &evidence.selector {
        validate_selector(result, common, &format!("{field}.selector"), selector);
    }
}

fn validate_semantic_locator(
    result: &mut IntentValidationResult,
    common: &IntentCommon,
    field: &str,
    locator: &SemanticLocator,
) {
    if locator.kind.trim().is_empty() || locator.language.trim().is_empty() {
        result.error(common, field, "kind and language are required");
    }
    if locator.package_path.trim().is_empty()
        && locator.qualified_name.trim().is_empty()
        && locator.repo_relative_path.trim().is_empty()
        && locator.module_path.trim().is_empty()
    {
        result.error(
            common,
            field,
            "must include a package, qualified name, repository path, or module path",
        );
    }
}

fn validate_work_references(
    result: &mut IntentValidationResult,
    common: &IntentCommon,
    references: &[RealizationWorkReference],
) {
    let mut seen = BTreeSet::new();
    for (index, reference) in references.iter().enumerate() {
        let field = format!("realization_work_refs[{index}]");
        if reference.rationale.trim().is_empty()
            || reference.recorded_at.trim().is_empty()
            || !matches!(
                reference.provenance,
                Provenance::Declared | Provenance::Imported
            )
        {
            result.error(
                common,
                &field,
                "requires rationale, declared/imported provenance, and recorded_at",
            );
        }
        let envelope = reference.bead_ref.as_external();
        let key = (
            envelope.native_id().as_str(),
            envelope.project_id().map(crate::ProjectId::as_str),
            reference.role,
        );
        if !seen.insert(key) {
            result.error(common, &field, "duplicates a Bead role breadcrumb");
        }
    }
}

fn validate_lifecycle_decision(result: &mut IntentValidationResult, value: &PlannedElement) {
    let common = &value.common;
    let required_kind = match value.lifecycle {
        IntentLifecycle::Withdrawn => Some(PlannedLifecycleDecisionKind::Withdrawal),
        IntentLifecycle::NotApplicable => Some(PlannedLifecycleDecisionKind::NotApplicable),
        IntentLifecycle::Superseded => None,
        IntentLifecycle::Proposed | IntentLifecycle::Accepted | IntentLifecycle::Deferred => {
            if value.lifecycle_decision.is_some() {
                result.error(
                    common,
                    "lifecycle_decision",
                    "active lifecycle must not carry a terminal decision",
                );
            }
            return;
        }
    };
    let Some(decision) = &value.lifecycle_decision else {
        result.error(
            common,
            "lifecycle_decision",
            "terminal lifecycle requires an explicit retained decision",
        );
        return;
    };
    if let Some(kind) = required_kind
        && decision.kind != kind
    {
        result.error(
            common,
            "lifecycle_decision.kind",
            format!("must be {kind:?} for this lifecycle"),
        );
    }
    if value.lifecycle == IntentLifecycle::Superseded
        && !matches!(
            decision.kind,
            PlannedLifecycleDecisionKind::Replacement | PlannedLifecycleDecisionKind::Supersession
        )
    {
        result.error(
            common,
            "lifecycle_decision.kind",
            "superseded lifecycle requires replacement or supersession",
        );
    }
    if decision.rationale.trim().is_empty()
        || decision.recorded_at.trim().is_empty()
        || !matches!(
            decision.provenance,
            Provenance::Declared | Provenance::Imported
        )
    {
        result.error(
            common,
            "lifecycle_decision",
            "requires rationale, declared/imported provenance, and recorded_at",
        );
    }
    let replacement_required = matches!(
        decision.kind,
        PlannedLifecycleDecisionKind::Replacement | PlannedLifecycleDecisionKind::Supersession
    );
    if replacement_required
        != decision
            .replacement_id
            .as_ref()
            .is_some_and(|id| !id.trim().is_empty())
    {
        result.error(
            common,
            "lifecycle_decision.replacement_id",
            "is required only for replacement or supersession",
        );
    }
}

fn validate_authority_extensions(
    result: &mut IntentValidationResult,
    common: &IntentCommon,
    path: &str,
    extensions: &BTreeMap<String, Value>,
) {
    const FORBIDDEN: &[&str] = &[
        "goal_id",
        "goal_ids",
        "goal_refs",
        "goal_status",
        "predicate",
        "reverse_links",
        "reverse_dependencies",
        "bead_ref",
        "bead_refs",
        "bead_id",
        "bead_ids",
        "bead_closed",
        "bead_status",
        "functional_fulfillment",
        "fulfillment",
        "fulfilled",
        "fulfillment_status",
        "satisfaction",
        "satisfied",
        "execution_id",
        "parent_execution_id",
        "operation",
        "scheduler",
        "schedule",
        "scheduled_at",
        "workflow_id",
        "task_id",
    ];
    for (key, value) in extensions {
        let field = format!("{path}.{key}");
        if FORBIDDEN.contains(&key.as_str()) {
            result.error(
                common,
                &field,
                "cross-domain authority is not valid architecture intent",
            );
        }
        validate_authority_value(result, common, &field, value);
    }
}

fn validate_authority_value(
    result: &mut IntentValidationResult,
    common: &IntentCommon,
    path: &str,
    value: &Value,
) {
    match value {
        Value::Object(object) => {
            let extensions = object
                .iter()
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect();
            validate_authority_extensions(result, common, path, &extensions);
        }
        Value::Array(values) => {
            for (index, value) in values.iter().enumerate() {
                validate_authority_value(result, common, &format!("{path}[{index}]"), value);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
}

/// Validate records individually and then validate stream-wide identities and references.
#[must_use]
pub fn validate_intent_records<'a>(
    records: impl IntoIterator<Item = &'a IntentRecord>,
) -> IntentValidationResult {
    let records = records.into_iter().collect::<Vec<_>>();
    let mut result = IntentValidationResult::default();
    let mut record_ids = BTreeSet::new();
    let mut addressable_ids = BTreeMap::new();
    for record in &records {
        result.issues.extend(record.validate().issues);
        let common = record.common();
        if !record_ids.insert(common.id.as_str()) {
            result.error(common, "id", "duplicates another retained record");
        }
        let addressable_id = match record {
            IntentRecord::PlannedElement(value) => value.stable_id(),
            _ => common.id.as_str(),
        };
        match addressable_ids.get(addressable_id) {
            None => {
                addressable_ids.insert(addressable_id, record.record_type());
            }
            Some(IntentRecordType::PlannedElement) if matches!(record, IntentRecord::PlannedElement(value) if value.is_v5()) =>
                {}
            Some(_) => {
                result.error(
                    common,
                    "id",
                    "duplicates another addressable intent identity",
                );
            }
        }
    }
    validate_v5_revision_histories(&records, &mut result);
    for record in &records {
        if let IntentRecord::Applicability(value) = record {
            for id in &value.intent_ids {
                if id == &value.common.id {
                    result.error(&value.common, "intent_ids", "must not reference itself");
                } else if !addressable_ids.contains_key(id.as_str()) {
                    result.error(
                        &value.common,
                        "intent_ids",
                        format!("references unknown intent {id:?}"),
                    );
                }
            }
        }
    }
    validate_planned_references(&records, &mut result);
    result
}

fn validate_v5_revision_histories(records: &[&IntentRecord], result: &mut IntentValidationResult) {
    let mut histories = BTreeMap::<&str, Vec<&PlannedElement>>::new();
    for record in records {
        if let IntentRecord::PlannedElement(value) = record {
            histories.entry(value.stable_id()).or_default().push(value);
        }
    }
    for (stable_id, history) in &mut histories {
        let has_v5 = history.iter().any(|revision| revision.is_v5());
        if !has_v5 {
            continue;
        }
        if history.iter().any(|revision| !revision.is_v5()) {
            result.error(
                &history[0].common,
                "planned_element_id",
                format!("stable identity {stable_id:?} mixes legacy and v5 records"),
            );
            continue;
        }
        history.sort_by_key(|revision| revision.revision);
        let mut witnesses = BTreeSet::new();
        let project_id = history[0].common.project_id.as_ref();
        for (index, revision) in history.iter().enumerate() {
            let expected = u64::try_from(index + 1).expect("revision count fits u64");
            if revision.revision != expected {
                result.error(
                    &revision.common,
                    "revision",
                    format!(
                        "retained revisions for {stable_id:?} must be contiguous from 1; expected {expected}"
                    ),
                );
            }
            if revision.common.project_id.as_ref() != project_id {
                result.error(
                    &revision.common,
                    "project_id",
                    "must remain stable across planned Element revisions",
                );
            }
            if !witnesses.insert(revision.content_witness.as_str()) {
                result.error(
                    &revision.common,
                    "content_witness",
                    "must differ from earlier retained revisions",
                );
            }
        }
    }
}

#[allow(clippy::too_many_lines)] // cross-record graph checks share indexes and cycle state
fn validate_planned_references(records: &[&IntentRecord], result: &mut IntentValidationResult) {
    let current_plans = current_planned_records(records);
    let current_records = records
        .iter()
        .copied()
        .filter(|record| match record {
            IntentRecord::PlannedElement(value) => current_plans
                .get(value.stable_id())
                .is_some_and(|current| current.common.id == value.common.id),
            _ => true,
        })
        .collect::<Vec<_>>();
    let by_id = current_records
        .iter()
        .map(|record| {
            let id = match record {
                IntentRecord::PlannedElement(value) => value.stable_id(),
                _ => record.common().id.as_str(),
            };
            (id, *record)
        })
        .collect::<BTreeMap<_, _>>();
    let elements = current_records
        .iter()
        .filter_map(|record| match record {
            IntentRecord::PlannedElement(value) => Some((value.stable_id(), value)),
            _ => None,
        })
        .collect::<BTreeMap<_, _>>();
    let mut accepted_replacements = BTreeMap::<&str, usize>::new();
    let parents_with_children = elements
        .values()
        .filter_map(|element| element.parent_id.as_deref())
        .collect::<BTreeSet<_>>();

    for record in &current_records {
        match record {
            IntentRecord::PlannedElement(value) => {
                if value.realization == RealizationExpectation::Composed
                    && !parents_with_children.contains(value.stable_id())
                {
                    result.error(
                        &value.common,
                        "realization",
                        "composed realization requires at least one direct child Element",
                    );
                }
                if let Some(parent_id) = value.parent_id.as_deref() {
                    if parent_id == value.stable_id() {
                        result.error(&value.common, "parent_id", "must not reference itself");
                    } else if !elements.contains_key(parent_id) {
                        result.error(
                            &value.common,
                            "parent_id",
                            format!("references unknown planned element {parent_id:?}"),
                        );
                    }
                }
                validate_supersedes(
                    record,
                    &value.common,
                    value.lifecycle,
                    &value.supersedes,
                    &by_id,
                    &mut accepted_replacements,
                    result,
                );
            }
            IntentRecord::PlannedRelationship(value) => {
                for (field, id) in [
                    ("source_id", value.source_id.as_str()),
                    ("target_id", value.target_id.as_str()),
                ] {
                    if !elements.contains_key(id) {
                        result.error(
                            &value.common,
                            field,
                            format!("references unknown planned element {id:?}"),
                        );
                    }
                }
                validate_supersedes(
                    record,
                    &value.common,
                    value.lifecycle,
                    &value.supersedes,
                    &by_id,
                    &mut accepted_replacements,
                    result,
                );
            }
            _ => {}
        }
    }

    for value in elements.values() {
        let mut seen = BTreeSet::new();
        let mut current = Some(value.common.id.as_str());
        while let Some(id) = current {
            if !seen.insert(id) {
                result.error(
                    &value.common,
                    "parent_id",
                    "planned hierarchy contains a cycle",
                );
                break;
            }
            current = elements
                .get(id)
                .and_then(|element| element.parent_id.as_deref());
        }
    }

    for record in &current_records {
        let start = record.common();
        let start_id = match record {
            IntentRecord::PlannedElement(value) => value.stable_id(),
            _ => start.id.as_str(),
        };
        let mut pending = vec![(start_id, BTreeSet::new())];
        while let Some((id, mut path)) = pending.pop() {
            if !path.insert(id) {
                result.error(start, "supersedes", "supersession graph contains a cycle");
                break;
            }
            let Some(next) = by_id.get(id) else {
                continue;
            };
            let supersedes = match next {
                IntentRecord::PlannedElement(value) => &value.supersedes,
                IntentRecord::PlannedRelationship(value) => &value.supersedes,
                _ => continue,
            };
            pending.extend(
                supersedes
                    .iter()
                    .map(|prior| (prior.as_str(), path.clone())),
            );
        }
    }

    for record in &current_records {
        let (common, lifecycle) = match record {
            IntentRecord::PlannedElement(value) => (&value.common, value.lifecycle),
            IntentRecord::PlannedRelationship(value) => (&value.common, value.lifecycle),
            _ => continue,
        };
        let replacements = accepted_replacements
            .get(match record {
                IntentRecord::PlannedElement(value) => value.stable_id(),
                _ => common.id.as_str(),
            })
            .copied()
            .unwrap_or_default();
        if lifecycle == IntentLifecycle::Superseded && replacements != 1 {
            result.error(
                common,
                "lifecycle",
                "superseded records must have exactly one accepted replacement",
            );
        } else if replacements > 1 {
            result.error(common, "id", "has more than one accepted replacement");
        }
    }
}

fn current_planned_records<'a>(
    records: &[&'a IntentRecord],
) -> BTreeMap<&'a str, &'a PlannedElement> {
    let mut current = BTreeMap::new();
    for record in records {
        if let IntentRecord::PlannedElement(value) = record {
            let replace = current
                .get(value.stable_id())
                .is_none_or(|prior: &&PlannedElement| value.revision > prior.revision);
            if replace {
                current.insert(value.stable_id(), value);
            }
        }
    }
    current
}

fn validate_supersedes<'a>(
    record: &IntentRecord,
    common: &IntentCommon,
    lifecycle: IntentLifecycle,
    supersedes: &'a [String],
    by_id: &BTreeMap<&str, &IntentRecord>,
    accepted_replacements: &mut BTreeMap<&'a str, usize>,
    result: &mut IntentValidationResult,
) {
    let record_id = match record {
        IntentRecord::PlannedElement(value) => value.stable_id(),
        _ => common.id.as_str(),
    };
    for id in supersedes {
        if id == record_id {
            result.error(common, "supersedes", "must not reference itself");
            continue;
        }
        let Some(prior) = by_id.get(id.as_str()) else {
            result.error(
                common,
                "supersedes",
                format!("references unknown intent {id:?}"),
            );
            continue;
        };
        if std::mem::discriminant(record) != std::mem::discriminant(*prior) {
            result.error(
                common,
                "supersedes",
                format!("must reference the same planned record type, got {id:?}"),
            );
            continue;
        }
        if lifecycle == IntentLifecycle::Accepted {
            *accepted_replacements.entry(id.as_str()).or_default() += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(value: &str) -> IntentRecord {
        serde_json::from_str(value).unwrap()
    }

    #[test]
    fn every_intent_variant_round_trips_with_extensions() {
        let records = [
            parse(
                r#"{"schema_version":"1.0","record_type":"intended_boundary","id":"boundary:core","provenance":"declared","boundary":{"layers":["core"]},"members":{"path_globs":["crates/elements-core/**"]},"future":{"x":1}}"#,
            ),
            parse(
                r#"{"schema_version":"1.0","record_type":"relationship_rule","id":"rule:no-ui","provenance":"declared","disposition":"forbidden","sources":{"layers":["core"]},"targets":{"layers":["ui"]},"relationship_kinds":["import"]}"#,
            ),
            parse(
                r#"{"schema_version":"1.0","record_type":"layer","id":"layer:core","provenance":"declared","name":"core","rank":10,"members":{"path_globs":["crates/elements-core/**"]}}"#,
            ),
            parse(
                r#"{"schema_version":"1.0","record_type":"ownership","id":"owner:core","provenance":"imported","subject":{"layers":["core"]},"owners":["team:architecture"]}"#,
            ),
            parse(
                r#"{"schema_version":"1.0","record_type":"applicability","id":"applies:ci","provenance":"declared","intent_ids":["rule:no-ui"],"branches":["main"]}"#,
            ),
        ];
        for record in records {
            let encoded = serde_json::to_string(&record).unwrap();
            let decoded: IntentRecord = serde_json::from_str(&encoded).unwrap();
            assert_eq!(decoded, record);
        }
    }

    #[test]
    fn intent_extensions_reject_cross_domain_authority_recursively() {
        for forbidden in [
            r#""goal_id":"goal:1""#,
            r#""goal_ids":["goal:1"]"#,
            r#""goal_refs":["goal:1"]"#,
            r#""goal_status":"fulfilled""#,
            r#""predicate":"achieves""#,
            r#""reverse_links":["goal:1"]"#,
            r#""bead_ref":"issue:1""#,
            r#""bead_refs":["issue:1"]"#,
            r#""bead_id":"issue:1""#,
            r#""bead_ids":["issue:1"]"#,
            r#""bead_closed":true"#,
            r#""bead_status":"closed""#,
            r#""functional_fulfillment":"complete""#,
            r#""fulfillment":{"status":"fulfilled"}"#,
            r#""fulfilled":true"#,
            r#""fulfillment_status":"fulfilled""#,
            r#""satisfaction":"complete""#,
            r#""satisfied":true"#,
            r#""execution_id":"exec:1""#,
            r#""parent_execution_id":"exec:parent""#,
            r#""scheduler":"agent-pool""#,
            r#""schedule":"nightly""#,
            r#""scheduled_at":"2026-07-22T00:00:00Z""#,
            r#""workflow_id":"workflow:1""#,
            r#""task_id":"task:1""#,
            r#""future":{"nested":{"operation":"deploy"}}"#,
        ] {
            let record = parse(&format!(
                r#"{{"schema_version":"1.0","record_type":"layer","id":"layer:boundary","provenance":"declared","name":"boundary","rank":1,"members":{{"path_globs":["src/**"]}},{forbidden}}}"#
            ));
            assert!(record.validate().has_errors(), "accepted {forbidden}");
        }
    }

    #[test]
    fn rejects_unsafe_or_ambiguous_intent() {
        let record = parse(
            r#"{"schema_version":"99","record_type":"relationship_rule","id":"r","provenance":"inferred","confidence":2,"source":{"line_start":9,"line_end":2},"disposition":"allowed","sources":{},"targets":{"layers":[""]},"relationship_kinds":[]}"#,
        );
        let validation = record.validate();
        assert!(validation.has_errors());
        let fields = validation
            .issues
            .iter()
            .map(|issue| issue.field.as_str())
            .collect::<Vec<_>>();
        assert!(fields.contains(&"schema_version"));
        assert!(fields.contains(&"provenance"));
        assert!(fields.contains(&"confidence"));
        assert!(fields.contains(&"source.line_end"));
        assert!(fields.contains(&"sources"));
        assert!(fields.contains(&"targets.layers"));
        assert!(fields.contains(&"relationship_kinds"));
    }

    #[test]
    fn validates_cross_record_applicability_references_and_duplicate_ids() {
        let rule = parse(
            r#"{"schema_version":"1.0","record_type":"relationship_rule","id":"rule","provenance":"declared","disposition":"allowed","sources":{"layers":["a"]},"targets":{"layers":["b"]},"relationship_kinds":["call"]}"#,
        );
        let applicability = parse(
            r#"{"schema_version":"1.0","record_type":"applicability","id":"application","provenance":"declared","intent_ids":["missing","application"]}"#,
        );
        let validation = validate_intent_records([&rule, &rule, &applicability]);
        assert!(validation.has_errors());
        assert!(
            validation
                .issues
                .iter()
                .any(|issue| issue.message.contains("duplicates"))
        );
        assert!(
            validation
                .issues
                .iter()
                .any(|issue| issue.message.contains("unknown"))
        );
        assert!(
            validation
                .issues
                .iter()
                .any(|issue| issue.message.contains("itself"))
        );
    }

    #[test]
    fn layer_membership_cannot_be_recursive() {
        let layer = parse(
            r#"{"schema_version":"1.0","record_type":"layer","id":"layer:a","provenance":"declared","name":"a","rank":1,"members":{"layers":["b"]}}"#,
        );
        let validation = layer.validate();
        assert!(validation.has_errors());
        assert_eq!(validation.issues[0].field, "members.layers");
    }

    #[test]
    fn planned_records_round_trip_at_version_1_1() {
        let records = [
            parse(
                r#"{"schema_version":"1.1","record_type":"planned_element","id":"plan:auth","provenance":"declared","name":"Authentication","specificity":"conceptual","lifecycle":"accepted","realization":"unspecified","future":{"review":"later"}}"#,
            ),
            parse(
                r#"{"schema_version":"1.1","record_type":"planned_element","id":"plan:token","provenance":"declared","name":"Token issuance","specificity":"function","lifecycle":"accepted","realization":"expected","parent_id":"plan:auth","mappings":[{"id":"token-function","semantic_locators":[{"kind":"function","language":"rust","repo_relative_path":"src/auth.rs","qualified_name":"issue_token"}],"cardinality":"one"}]}"#,
            ),
            parse(
                r#"{"schema_version":"1.1","record_type":"planned_relationship","id":"plan-rel:auth-token","provenance":"declared","source_id":"plan:auth","target_id":"plan:token","kind":"depends_on","lifecycle":"accepted","realization":"expected","observed_kinds":["call"]}"#,
            ),
            parse(
                r#"{"schema_version":"1.1","record_type":"planned_element","id":"plan:composed","provenance":"declared","name":"Composed capability","specificity":"capability","lifecycle":"accepted","realization":"composed"}"#,
            ),
            parse(
                r#"{"schema_version":"1.1","record_type":"planned_element","id":"plan:composed-child","provenance":"declared","name":"Composed child","specificity":"file","lifecycle":"accepted","realization":"expected","parent_id":"plan:composed","mappings":[{"id":"child-file","element_ids":["file:child"]}]}"#,
            ),
        ];
        assert!(!validate_intent_records(&records).has_errors());
        for record in records {
            let encoded = serde_json::to_string(&record).unwrap();
            assert_eq!(
                serde_json::from_str::<IntentRecord>(&encoded).unwrap(),
                record
            );
        }
    }

    #[test]
    fn composed_realization_requires_children_and_rejects_direct_evidence() {
        let childless = parse(
            r#"{"schema_version":"1.1","record_type":"planned_element","id":"plan:childless","provenance":"declared","name":"Childless","specificity":"capability","lifecycle":"accepted","realization":"composed"}"#,
        );
        let mapped = parse(
            r#"{"schema_version":"1.1","record_type":"planned_element","id":"plan:mapped","provenance":"declared","name":"Mapped","specificity":"capability","lifecycle":"accepted","realization":"composed","mappings":[{"id":"file","element_ids":["file:a"],"requirement":"supporting"}]}"#,
        );
        let relationship = parse(
            r#"{"schema_version":"1.1","record_type":"planned_relationship","id":"plan-rel:composed","provenance":"declared","source_id":"plan:source","target_id":"plan:target","kind":"depends_on","lifecycle":"accepted","realization":"composed"}"#,
        );
        let source = parse(
            r#"{"schema_version":"1.1","record_type":"planned_element","id":"plan:source","provenance":"declared","name":"Source","specificity":"file","lifecycle":"accepted"}"#,
        );
        let target = parse(
            r#"{"schema_version":"1.1","record_type":"planned_element","id":"plan:target","provenance":"declared","name":"Target","specificity":"file","lifecycle":"accepted"}"#,
        );

        let validation =
            validate_intent_records([&childless, &mapped, &relationship, &source, &target]);
        assert!(validation.has_errors());
        assert!(validation.issues.iter().any(|issue| {
            issue.record_id == "plan:childless"
                && issue.message.contains("at least one direct child")
        }));
        assert!(validation.issues.iter().any(|issue| {
            issue.record_id == "plan:mapped" && issue.message.contains("must not declare")
        }));
        assert!(validation.issues.iter().any(|issue| {
            issue.record_id == "plan-rel:composed"
                && issue.message.contains("only for planned elements")
        }));
    }

    #[test]
    fn v4_intent_supports_native_authoring_and_exact_migration_witnesses() {
        let valid = parse(
            r#"{"schema_version":"elements.intent/2.0","record_type":"planned_element","id":"plan:v4","provenance":"declared","project_id":"project:test","migration":{"system_spec_version":"4.0","source_schema_version":"1.1","source_sequence":1,"source_record_digest":"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"},"name":"V4 intent","specificity":"capability","lifecycle":"accepted","realization":"unspecified"}"#,
        );
        assert!(!valid.validate().has_errors());
        let encoded = serde_json::to_string(&valid).unwrap();
        assert_eq!(
            serde_json::from_str::<IntentRecord>(&encoded).unwrap(),
            valid
        );

        let native = parse(
            r#"{"schema_version":"elements.intent/2.0","record_type":"planned_element","id":"plan:native","provenance":"declared","project_id":"project:test","name":"Native v4 intent","specificity":"capability","lifecycle":"proposed","realization":"unspecified"}"#,
        );
        assert!(!native.validate().has_errors());
        assert!(native.common().migration.is_none());

        for invalid in [
            encoded.replace(r#""project_id":"project:test","#, ""),
            encoded.replace("sha256:0123456789abcdef", "md5:0123456789abcdef"),
        ] {
            assert!(
                serde_json::from_str::<IntentRecord>(&invalid)
                    .unwrap()
                    .validate()
                    .has_errors()
            );
        }
    }

    #[test]
    fn planned_records_require_version_1_1_but_legacy_records_remain_valid() {
        let legacy = parse(
            r#"{"schema_version":"1.0","record_type":"ownership","id":"owner:core","provenance":"declared","subject":{"path_globs":["core/**"]},"owners":["team:core"]}"#,
        );
        let planned = parse(
            r#"{"schema_version":"1.0","record_type":"planned_element","id":"plan:old","provenance":"declared","name":"Old","specificity":"conceptual","lifecycle":"accepted"}"#,
        );
        assert!(!legacy.validate().has_errors());
        assert!(planned.validate().has_errors());
    }

    #[test]
    fn validates_planned_hierarchy_references_and_supersession() {
        let old = parse(
            r#"{"schema_version":"1.1","record_type":"planned_element","id":"plan:old","provenance":"declared","name":"Old","specificity":"capability","lifecycle":"superseded"}"#,
        );
        let replacement = parse(
            r#"{"schema_version":"1.1","record_type":"planned_element","id":"plan:new","provenance":"declared","name":"New","specificity":"capability","lifecycle":"accepted","parent_id":"plan:child","supersedes":["plan:old"]}"#,
        );
        let child = parse(
            r#"{"schema_version":"1.1","record_type":"planned_element","id":"plan:child","provenance":"declared","name":"Child","specificity":"file","lifecycle":"accepted","parent_id":"plan:new"}"#,
        );
        let relationship = parse(
            r#"{"schema_version":"1.1","record_type":"planned_relationship","id":"plan-rel:missing","provenance":"declared","source_id":"plan:new","target_id":"plan:absent","kind":"depends_on","lifecycle":"accepted"}"#,
        );
        let validation = validate_intent_records([&old, &replacement, &child, &relationship]);
        assert!(validation.has_errors());
        assert!(
            validation
                .issues
                .iter()
                .any(|issue| issue.message.contains("hierarchy contains a cycle"))
        );
        assert!(
            validation
                .issues
                .iter()
                .any(|issue| issue.message.contains("unknown planned element"))
        );
        assert!(
            !validation
                .issues
                .iter()
                .any(|issue| issue.message.contains("exactly one accepted replacement"))
        );
    }

    #[test]
    fn rejects_ambiguous_mapping_and_supersession_cycle() {
        let first = parse(
            r#"{"schema_version":"1.1","record_type":"planned_element","id":"plan:a","provenance":"declared","name":"A","specificity":"file","lifecycle":"accepted","realization":"expected","mappings":[{"id":"ambiguous","element_ids":["file:a"],"selector":{"path_globs":["a.rs"]}}],"supersedes":["plan:b"]}"#,
        );
        let second = parse(
            r#"{"schema_version":"1.1","record_type":"planned_element","id":"plan:b","provenance":"declared","name":"B","specificity":"file","lifecycle":"accepted","supersedes":["plan:a"]}"#,
        );
        let validation = validate_intent_records([&first, &second]);
        assert!(validation.has_errors());
        assert!(
            validation
                .issues
                .iter()
                .any(|issue| issue.message.contains("exactly one"))
        );
        assert!(validation.issues.iter().any(|issue| {
            issue
                .message
                .contains("supersession graph contains a cycle")
        }));
    }

    #[test]
    fn v5_planned_revisions_preserve_stable_identity_and_typed_breadcrumbs() {
        let proposed = parse(
            r#"{"schema_version":"elements.intent/3.0","record_type":"planned_element","id":"plan-revision:api:1","planned_element_id":"plan:api","revision":1,"content_witness":"sha256:0000000000000000000000000000000000000000000000000000000000000000","recorded_at":"2026-07-23T00:00:00Z","provenance":"declared","project_id":"project:test","name":"API","specificity":"package","lifecycle":"proposed","plan_kind":"concrete","realization":"expected","primary_realization":{"mechanism":"element_id","element_id":"el:api"},"realization_binding_revision_id":"binding:api:1","supporting_observed_evidence":[{"id":"api-tests","element_ids":["el:api-tests"],"rationale":"verification"}],"realization_work_refs":[{"bead_ref":{"reference_version":"4.0","provider":"beads","record_kind":"issue","native_id":"work:api"},"role":"realize","rationale":"commission API implementation","provenance":"declared","recorded_at":"2026-07-23T00:00:00Z"}]}"#,
        );
        let accepted = parse(
            r#"{"schema_version":"elements.intent/3.0","record_type":"planned_element","id":"plan-revision:api:2","planned_element_id":"plan:api","revision":2,"content_witness":"sha256:1111111111111111111111111111111111111111111111111111111111111111","recorded_at":"2026-07-23T01:00:00Z","provenance":"declared","project_id":"project:test","name":"API","specificity":"package","lifecycle":"accepted","plan_kind":"concrete","realization":"expected","primary_realization":{"mechanism":"element_id","element_id":"el:api"},"realization_binding_revision_id":"binding:api:1","supporting_observed_evidence":[{"id":"api-tests","element_ids":["el:api-tests"],"rationale":"verification"}],"realization_work_refs":[{"bead_ref":{"reference_version":"4.0","provider":"beads","record_kind":"issue","native_id":"work:api"},"role":"realize","rationale":"commission API implementation","provenance":"declared","recorded_at":"2026-07-23T00:00:00Z"}]}"#,
        );
        let validation = validate_intent_records([&proposed, &accepted]);
        assert!(!validation.has_errors(), "{:?}", validation.issues);
        for record in [proposed, accepted] {
            let IntentRecord::PlannedElement(plan) = &record else {
                panic!("expected planned element");
            };
            assert_eq!(plan.stable_id(), "plan:api");
            let encoded = serde_json::to_string(&record).unwrap();
            assert_eq!(
                serde_json::from_str::<IntentRecord>(&encoded).unwrap(),
                record
            );
        }
    }

    #[test]
    fn v5_composed_plans_have_children_but_no_direct_counterpart() {
        let root = parse(
            r#"{"schema_version":"elements.intent/3.0","record_type":"planned_element","id":"plan-revision:system:1","planned_element_id":"plan:system","revision":1,"content_witness":"sha256:2222222222222222222222222222222222222222222222222222222222222222","recorded_at":"2026-07-23T00:00:00Z","provenance":"declared","project_id":"project:test","name":"System","specificity":"capability","lifecycle":"accepted","plan_kind":"composed","realization":"composed"}"#,
        );
        let child = parse(
            r#"{"schema_version":"elements.intent/3.0","record_type":"planned_element","id":"plan-revision:api:1","planned_element_id":"plan:api","revision":1,"content_witness":"sha256:3333333333333333333333333333333333333333333333333333333333333333","recorded_at":"2026-07-23T00:00:00Z","provenance":"declared","project_id":"project:test","name":"API","specificity":"package","lifecycle":"accepted","plan_kind":"concrete","realization":"expected","primary_realization":{"mechanism":"selector","selector":{"kinds":["package"],"path_globs":["crates/api"]}},"realization_binding_revision_id":"binding:api:1","parent_id":"plan:system"}"#,
        );
        let validation = validate_intent_records([&root, &child]);
        assert!(!validation.has_errors(), "{:?}", validation.issues);

        let invalid = parse(
            r#"{"schema_version":"elements.intent/3.0","record_type":"planned_element","id":"plan-revision:bad:1","planned_element_id":"plan:bad","revision":1,"content_witness":"sha256:4444444444444444444444444444444444444444444444444444444444444444","recorded_at":"2026-07-23T00:00:00Z","provenance":"declared","project_id":"project:test","name":"Bad","specificity":"package","lifecycle":"accepted","plan_kind":"composed","realization":"composed","primary_realization":{"mechanism":"element_id","element_id":"el:bad"},"realization_binding_revision_id":"binding:bad:1"}"#,
        );
        assert!(invalid.validate().issues.iter().any(|issue| {
            issue
                .message
                .contains("must not declare a direct observed counterpart")
        }));
    }

    #[test]
    fn v5_terminal_lifecycle_and_revision_history_are_explicit() {
        let missing_decision = parse(
            r#"{"schema_version":"elements.intent/3.0","record_type":"planned_element","id":"plan-revision:old:1","planned_element_id":"plan:old","revision":1,"content_witness":"sha256:5555555555555555555555555555555555555555555555555555555555555555","recorded_at":"2026-07-23T00:00:00Z","provenance":"declared","project_id":"project:test","name":"Old","specificity":"file","lifecycle":"withdrawn","plan_kind":"concrete","realization":"expected"}"#,
        );
        assert!(missing_decision.validate().issues.iter().any(|issue| {
            issue.field == "lifecycle_decision" && issue.message.contains("explicit")
        }));

        let first = parse(
            r#"{"schema_version":"elements.intent/3.0","record_type":"planned_element","id":"plan-revision:gap:1","planned_element_id":"plan:gap","revision":1,"content_witness":"sha256:6666666666666666666666666666666666666666666666666666666666666666","recorded_at":"2026-07-23T00:00:00Z","provenance":"declared","project_id":"project:test","name":"Gap","specificity":"file","lifecycle":"proposed","plan_kind":"concrete","realization":"expected","primary_realization":{"mechanism":"element_id","element_id":"el:gap"},"realization_binding_revision_id":"binding:gap:1"}"#,
        );
        let third = parse(
            r#"{"schema_version":"elements.intent/3.0","record_type":"planned_element","id":"plan-revision:gap:3","planned_element_id":"plan:gap","revision":3,"content_witness":"sha256:7777777777777777777777777777777777777777777777777777777777777777","recorded_at":"2026-07-23T02:00:00Z","provenance":"declared","project_id":"project:test","name":"Gap","specificity":"file","lifecycle":"not_applicable","plan_kind":"concrete","realization":"expected","lifecycle_decision":{"kind":"not_applicable","rationale":"platform does not use this path","provenance":"declared","recorded_at":"2026-07-23T02:00:00Z"}}"#,
        );
        let validation = validate_intent_records([&first, &third]);
        assert!(
            validation
                .issues
                .iter()
                .any(|issue| { issue.field == "revision" && issue.message.contains("contiguous") })
        );
    }

    #[test]
    fn v5_rejects_legacy_multi_mapping_and_wrong_work_reference_direction() {
        let mapped = parse(
            r#"{"schema_version":"elements.intent/3.0","record_type":"planned_element","id":"plan-revision:mapped:1","planned_element_id":"plan:mapped","revision":1,"content_witness":"sha256:8888888888888888888888888888888888888888888888888888888888888888","recorded_at":"2026-07-23T00:00:00Z","provenance":"declared","project_id":"project:test","name":"Mapped","specificity":"file","lifecycle":"accepted","plan_kind":"concrete","realization":"expected","primary_realization":{"mechanism":"element_id","element_id":"el:mapped"},"realization_binding_revision_id":"binding:mapped:1","mappings":[{"id":"legacy","element_ids":["el:a","el:b"],"cardinality":"one_or_more"}]}"#,
        );
        assert!(mapped.validate().issues.iter().any(|issue| {
            issue.field == "mappings" && issue.message.contains("migration input")
        }));

        let wrong_provider = r#"{"schema_version":"elements.intent/3.0","record_type":"planned_element","id":"plan-revision:wrong:1","planned_element_id":"plan:wrong","revision":1,"content_witness":"sha256:9999999999999999999999999999999999999999999999999999999999999999","recorded_at":"2026-07-23T00:00:00Z","provenance":"declared","project_id":"project:test","name":"Wrong","specificity":"file","lifecycle":"accepted","plan_kind":"concrete","realization":"expected","primary_realization":{"mechanism":"element_id","element_id":"el:wrong"},"realization_binding_revision_id":"binding:wrong:1","realization_work_refs":[{"bead_ref":{"reference_version":"4.0","provider":"goals","record_kind":"goal","native_id":"goal:wrong"},"role":"realize","rationale":"wrong authority","provenance":"declared","recorded_at":"2026-07-23T00:00:00Z"}]}"#;
        assert!(serde_json::from_str::<IntentRecord>(wrong_provider).is_err());
    }
}
