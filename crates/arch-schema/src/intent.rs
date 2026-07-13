use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{DependencyKind, PolicyEnforcement, Provenance, Severity, SourceTrace};

/// Current version of the language-neutral architecture intent stream.
pub const INTENT_SCHEMA_VERSION: &str = "1.0";

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IntentRecordType {
    IntendedBoundary,
    RelationshipRule,
    Layer,
    Ownership,
    Applicability,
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

#[derive(Clone, Debug, PartialEq)]
pub enum IntentRecord {
    IntendedBoundary(IntendedBoundary),
    RelationshipRule(RelationshipRule),
    Layer(LayerIntent),
    Ownership(OwnershipIntent),
    Applicability(ApplicabilityIntent),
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
    if common.schema_version != INTENT_SCHEMA_VERSION {
        result.error(
            common,
            "schema_version",
            format!(
                "unsupported version {:?}; supported version is {INTENT_SCHEMA_VERSION:?}",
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
    }
    result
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
    for record in records {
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
    result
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
                r#"{"schema_version":"1.0","record_type":"intended_boundary","id":"boundary:core","provenance":"declared","boundary":{"layers":["core"]},"members":{"path_globs":["crates/arch-core/**"]},"future":{"x":1}}"#,
            ),
            parse(
                r#"{"schema_version":"1.0","record_type":"relationship_rule","id":"rule:no-ui","provenance":"declared","disposition":"forbidden","sources":{"layers":["core"]},"targets":{"layers":["ui"]},"relationship_kinds":["import"]}"#,
            ),
            parse(
                r#"{"schema_version":"1.0","record_type":"layer","id":"layer:core","provenance":"declared","name":"core","rank":10,"members":{"path_globs":["crates/arch-core/**"]}}"#,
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
}
