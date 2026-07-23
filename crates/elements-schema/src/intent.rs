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
/// Multi-application system specification witnessed by migrated intent.
pub const SYSTEM_SPEC_VERSION: &str = "4.0";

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

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct PlannedElement {
    #[serde(flatten)]
    pub common: IntentCommon,
    pub name: String,
    pub specificity: PlannedSpecificity,
    pub lifecycle: IntentLifecycle,
    #[serde(default)]
    pub realization: RealizationExpectation,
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
    {
        result.error(
            common,
            "schema_version",
            format!(
                "unsupported version {:?}; supported versions are {LEGACY_INTENT_SCHEMA_VERSION:?}, {INTENT_SCHEMA_VERSION:?}, and {V4_INTENT_SCHEMA_VERSION:?}",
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
    {
        result.error(
            common,
            "schema_version",
            format!(
                "planned records require version {INTENT_SCHEMA_VERSION:?} or {V4_INTENT_SCHEMA_VERSION:?}"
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
            if migration.system_spec_version != SYSTEM_SPEC_VERSION {
                result.error(
                    common,
                    "migration.system_spec_version",
                    format!("must be {SYSTEM_SPEC_VERSION:?}"),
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
    } else if common.project_id.is_some() || common.migration.is_some() {
        result.error(
            common,
            "project_id",
            "v4 project and migration metadata require the v4 intent schema",
        );
    }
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
    let mut ids = BTreeSet::new();
    for record in &records {
        result.issues.extend(record.validate().issues);
        let common = record.common();
        if !ids.insert(common.id.as_str()) {
            result.error(common, "id", "duplicates another intent record");
        }
    }
    for record in &records {
        if let IntentRecord::Applicability(value) = record {
            for id in &value.intent_ids {
                if id == &value.common.id {
                    result.error(&value.common, "intent_ids", "must not reference itself");
                } else if !ids.contains(id.as_str()) {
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

#[allow(clippy::too_many_lines)] // cross-record graph checks share indexes and cycle state
fn validate_planned_references(records: &[&IntentRecord], result: &mut IntentValidationResult) {
    let by_id = records
        .iter()
        .map(|record| (record.common().id.as_str(), *record))
        .collect::<BTreeMap<_, _>>();
    let elements = records
        .iter()
        .filter_map(|record| match record {
            IntentRecord::PlannedElement(value) => Some((value.common.id.as_str(), value)),
            _ => None,
        })
        .collect::<BTreeMap<_, _>>();
    let mut accepted_replacements = BTreeMap::<&str, usize>::new();
    let parents_with_children = elements
        .values()
        .filter_map(|element| element.parent_id.as_deref())
        .collect::<BTreeSet<_>>();

    for record in records {
        match record {
            IntentRecord::PlannedElement(value) => {
                if value.realization == RealizationExpectation::Composed
                    && !parents_with_children.contains(value.common.id.as_str())
                {
                    result.error(
                        &value.common,
                        "realization",
                        "composed realization requires at least one direct child Element",
                    );
                }
                if let Some(parent_id) = value.parent_id.as_deref() {
                    if parent_id == value.common.id {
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

    for record in records {
        let start = record.common();
        let mut pending = vec![(start.id.as_str(), BTreeSet::new())];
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

    for record in records {
        let (common, lifecycle) = match record {
            IntentRecord::PlannedElement(value) => (&value.common, value.lifecycle),
            IntentRecord::PlannedRelationship(value) => (&value.common, value.lifecycle),
            _ => continue,
        };
        let replacements = accepted_replacements
            .get(common.id.as_str())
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

fn validate_supersedes<'a>(
    record: &IntentRecord,
    common: &IntentCommon,
    lifecycle: IntentLifecycle,
    supersedes: &'a [String],
    by_id: &BTreeMap<&str, &IntentRecord>,
    accepted_replacements: &mut BTreeMap<&'a str, usize>,
    result: &mut IntentValidationResult,
) {
    for id in supersedes {
        if id == &common.id {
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
}
