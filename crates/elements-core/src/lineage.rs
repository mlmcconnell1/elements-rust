//! Architecture-local assessment provenance and bounded context contracts.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Deserializer, Serialize};

use crate::ArchitectureModel;

pub const ARCHITECTURE_ASSESSMENT_CONTRACT_VERSION: &str = "elements.architecture-assessment/1.0";
pub const ARCHITECTURE_CONTEXT_CONTRACT_VERSION: &str = "elements.architecture-context/1.0";

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchitectureAssessmentKind {
    Extraction,
    Reconciliation,
    Policy,
    Freshness,
    Annotation,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchitectureAssessmentStatus {
    Satisfied,
    Violated,
    Indeterminate,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchitectureProvenanceKind {
    Deterministic,
    Declared,
    Inferred,
    Imported,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchitectureProvenance {
    pub kind: ArchitectureProvenanceKind,
    pub producer: String,
}

/// One immutable architecture assessment. It cannot represent functional work
/// execution, cross-domain predicates, or another provider's lifecycle.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchitectureAssessmentRecord {
    #[serde(deserialize_with = "deserialize_assessment_version")]
    pub contract_version: String,
    pub assessment_id: String,
    pub sequence: u64,
    pub kind: ArchitectureAssessmentKind,
    pub status: ArchitectureAssessmentStatus,
    #[serde(default)]
    pub element_ids: Vec<String>,
    pub summary: String,
    pub provenance: ArchitectureProvenance,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchitectureContextKind {
    Summary,
    Source,
    Dependency,
    Diagnostic,
    Assessment,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchitectureContextPurpose {
    Inspect,
    Reconcile,
    AssessImpact,
    Enrich,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchitectureContextSource {
    Scaffold,
    Annotation,
    Graph,
    Intent,
    Assessment,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchitectureContextRequest {
    #[serde(deserialize_with = "deserialize_context_version")]
    pub contract_version: String,
    pub element_ids: Vec<String>,
    pub purpose: ArchitectureContextPurpose,
    pub max_items: usize,
    pub max_bytes: usize,
}

/// One architecture-owned context candidate.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchitectureContextFragment {
    pub element_id: String,
    pub kind: ArchitectureContextKind,
    pub content: String,
    pub priority: u16,
    pub source: ArchitectureContextSource,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchitectureContextBundle {
    #[serde(deserialize_with = "deserialize_context_version")]
    pub contract_version: String,
    pub purpose: ArchitectureContextPurpose,
    pub items: Vec<ArchitectureContextFragment>,
    pub total_candidates: usize,
    pub used_bytes: usize,
    pub truncated: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ArchitectureAuthorityError {
    UnsupportedVersion(String),
    EmptyField(&'static str),
    InvalidBound(&'static str),
    UnknownElement(String),
    DuplicateAssessment(String),
}

impl std::fmt::Display for ArchitectureAuthorityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedVersion(v) => {
                write!(f, "unsupported architecture contract version {v:?}")
            }
            Self::EmptyField(field) => write!(f, "{field} must not be empty"),
            Self::InvalidBound(field) => write!(f, "{field} must be greater than zero"),
            Self::UnknownElement(id) => write!(f, "unknown architecture element {id:?}"),
            Self::DuplicateAssessment(id) => write!(f, "duplicate assessment {id:?}"),
        }
    }
}

impl std::error::Error for ArchitectureAuthorityError {}

pub trait ArchitectureElementCatalog: Send + Sync {
    fn contains_element(&self, id: &str) -> bool;
}

impl ArchitectureElementCatalog for ArchitectureModel {
    fn contains_element(&self, id: &str) -> bool {
        self.element(id).is_some()
    }
}

/// Architecture-assessment persistence boundary.
pub trait ArchitectureAssessmentStore: Send + Sync {
    /// Appends one assessment after validating its architecture-local links.
    ///
    /// # Errors
    ///
    /// Returns an error when the contract version or required fields are
    /// invalid, a referenced Element is unknown, or the assessment identity
    /// already exists.
    fn append(
        &mut self,
        record: ArchitectureAssessmentRecord,
        elements: &dyn ArchitectureElementCatalog,
    ) -> Result<(), ArchitectureAuthorityError>;
    fn assessment(&self, id: &str) -> Option<&ArchitectureAssessmentRecord>;
    fn for_element(&self, element_id: &str) -> Vec<&ArchitectureAssessmentRecord>;
}

#[derive(Clone, Debug, Default)]
pub struct InMemoryArchitectureAssessments {
    records: BTreeMap<String, ArchitectureAssessmentRecord>,
    by_element: BTreeMap<String, BTreeSet<String>>,
}

impl ArchitectureAssessmentStore for InMemoryArchitectureAssessments {
    fn append(
        &mut self,
        mut record: ArchitectureAssessmentRecord,
        elements: &dyn ArchitectureElementCatalog,
    ) -> Result<(), ArchitectureAuthorityError> {
        validate_assessment_version(&record.contract_version)?;
        nonempty("assessment_id", &record.assessment_id)?;
        nonempty("summary", &record.summary)?;
        nonempty("provenance.producer", &record.provenance.producer)?;
        if self.records.contains_key(&record.assessment_id) {
            return Err(ArchitectureAuthorityError::DuplicateAssessment(
                record.assessment_id,
            ));
        }
        record.element_ids.sort();
        record.element_ids.dedup();
        for id in &record.element_ids {
            if !elements.contains_element(id) {
                return Err(ArchitectureAuthorityError::UnknownElement(id.clone()));
            }
        }
        let assessment_id = record.assessment_id.clone();
        for element_id in &record.element_ids {
            self.by_element
                .entry(element_id.clone())
                .or_default()
                .insert(assessment_id.clone());
        }
        self.records.insert(assessment_id, record);
        Ok(())
    }

    fn assessment(&self, id: &str) -> Option<&ArchitectureAssessmentRecord> {
        self.records.get(id)
    }

    fn for_element(&self, element_id: &str) -> Vec<&ArchitectureAssessmentRecord> {
        let mut records = self
            .by_element
            .get(element_id)
            .into_iter()
            .flatten()
            .filter_map(|id| self.records.get(id))
            .collect::<Vec<_>>();
        records.sort_by(|left, right| {
            left.sequence
                .cmp(&right.sequence)
                .then(left.assessment_id.cmp(&right.assessment_id))
        });
        records
    }
}

/// Compose architecture-local candidates into one reproducibly ordered,
/// strictly bounded bundle. Oversize candidates are skipped rather than
/// partially emitted.
///
/// # Errors
///
/// Returns an error for an unsupported contract version, invalid request
/// bounds, unknown architecture Elements, or an invalid candidate.
pub fn build_architecture_context(
    request: &ArchitectureContextRequest,
    elements: &dyn ArchitectureElementCatalog,
    mut candidates: Vec<ArchitectureContextFragment>,
) -> Result<ArchitectureContextBundle, ArchitectureAuthorityError> {
    validate_context_version(&request.contract_version)?;
    if request.max_items == 0 {
        return Err(ArchitectureAuthorityError::InvalidBound("max_items"));
    }
    if request.max_bytes == 0 {
        return Err(ArchitectureAuthorityError::InvalidBound("max_bytes"));
    }
    for id in &request.element_ids {
        if !elements.contains_element(id) {
            return Err(ArchitectureAuthorityError::UnknownElement(id.clone()));
        }
    }
    for candidate in &candidates {
        if !elements.contains_element(&candidate.element_id) {
            return Err(ArchitectureAuthorityError::UnknownElement(
                candidate.element_id.clone(),
            ));
        }
        nonempty("candidate.content", &candidate.content)?;
    }
    candidates.sort_by(|left, right| {
        right
            .priority
            .cmp(&left.priority)
            .then(left.element_id.cmp(&right.element_id))
            .then(left.kind.cmp(&right.kind))
            .then(left.source.cmp(&right.source))
            .then(left.content.cmp(&right.content))
    });
    candidates.dedup();
    let total_candidates = candidates.len();
    let mut items = Vec::new();
    let mut used_bytes: usize = 0;
    for candidate in candidates {
        let bytes = candidate.content.len();
        if items.len() >= request.max_items || used_bytes.saturating_add(bytes) > request.max_bytes
        {
            continue;
        }
        used_bytes += bytes;
        items.push(candidate);
    }
    Ok(ArchitectureContextBundle {
        contract_version: ARCHITECTURE_CONTEXT_CONTRACT_VERSION.to_owned(),
        purpose: request.purpose,
        truncated: items.len() < total_candidates,
        items,
        total_candidates,
        used_bytes,
    })
}

fn validate_assessment_version(version: &str) -> Result<(), ArchitectureAuthorityError> {
    if version == ARCHITECTURE_ASSESSMENT_CONTRACT_VERSION {
        Ok(())
    } else {
        Err(ArchitectureAuthorityError::UnsupportedVersion(
            version.to_owned(),
        ))
    }
}

fn validate_context_version(version: &str) -> Result<(), ArchitectureAuthorityError> {
    if version == ARCHITECTURE_CONTEXT_CONTRACT_VERSION {
        Ok(())
    } else {
        Err(ArchitectureAuthorityError::UnsupportedVersion(
            version.to_owned(),
        ))
    }
}

fn deserialize_assessment_version<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    let version = String::deserialize(deserializer)?;
    validate_assessment_version(&version).map_err(serde::de::Error::custom)?;
    Ok(version)
}

fn deserialize_context_version<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    let version = String::deserialize(deserializer)?;
    validate_context_version(&version).map_err(serde::de::Error::custom)?;
    Ok(version)
}

fn nonempty(field: &'static str, value: &str) -> Result<(), ArchitectureAuthorityError> {
    if value.trim().is_empty() {
        Err(ArchitectureAuthorityError::EmptyField(field))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Elements(BTreeSet<String>);
    impl ArchitectureElementCatalog for Elements {
        fn contains_element(&self, id: &str) -> bool {
            self.0.contains(id)
        }
    }
    fn elements() -> Elements {
        Elements(["a".into(), "b".into()].into())
    }
    fn record(id: &str, sequence: u64) -> ArchitectureAssessmentRecord {
        ArchitectureAssessmentRecord {
            contract_version: ARCHITECTURE_ASSESSMENT_CONTRACT_VERSION.into(),
            assessment_id: id.into(),
            sequence,
            kind: ArchitectureAssessmentKind::Reconciliation,
            status: ArchitectureAssessmentStatus::Satisfied,
            element_ids: vec!["a".into(), "a".into()],
            summary: "architecture matches intent".into(),
            provenance: ArchitectureProvenance {
                kind: ArchitectureProvenanceKind::Deterministic,
                producer: "elements-rust".into(),
            },
        }
    }

    #[test]
    fn assessments_validate_elements_and_have_stable_order() {
        let mut store = InMemoryArchitectureAssessments::default();
        let catalog = elements();
        store.append(record("root", 1), &catalog).unwrap();
        store.append(record("later", 3), &catalog).unwrap();
        store.append(record("middle", 2), &catalog).unwrap();
        assert_eq!(store.assessment("root").unwrap().element_ids, ["a"]);
        assert_eq!(
            store
                .for_element("a")
                .iter()
                .map(|r| r.assessment_id.as_str())
                .collect::<Vec<_>>(),
            ["root", "middle", "later"]
        );
        assert!(matches!(
            store.append(record("root", 4), &catalog),
            Err(ArchitectureAuthorityError::DuplicateAssessment(_))
        ));
        let mut unknown = record("unknown", 4);
        unknown.element_ids = vec!["missing".into()];
        assert!(matches!(
            store.append(unknown, &catalog),
            Err(ArchitectureAuthorityError::UnknownElement(_))
        ));
    }

    fn fragment(
        id: &str,
        content: &str,
        priority: u16,
        source: ArchitectureContextSource,
    ) -> ArchitectureContextFragment {
        ArchitectureContextFragment {
            element_id: id.into(),
            kind: ArchitectureContextKind::Summary,
            content: content.into(),
            priority,
            source,
        }
    }

    #[test]
    fn context_is_input_order_independent_and_strictly_bounded() {
        let request = ArchitectureContextRequest {
            contract_version: ARCHITECTURE_CONTEXT_CONTRACT_VERSION.into(),
            element_ids: vec!["a".into()],
            purpose: ArchitectureContextPurpose::Inspect,
            max_items: 2,
            max_bytes: 5,
        };
        let low = fragment("b", "zz", 1, ArchitectureContextSource::Annotation);
        let high = fragment("a", "abc", 9, ArchitectureContextSource::Scaffold);
        let oversize = fragment("b", "toolong", 8, ArchitectureContextSource::Graph);
        let one = build_architecture_context(
            &request,
            &elements(),
            vec![low.clone(), high.clone(), oversize.clone()],
        )
        .unwrap();
        let two =
            build_architecture_context(&request, &elements(), vec![oversize, high, low]).unwrap();
        assert_eq!(one, two);
        assert_eq!(one.used_bytes, 5);
        assert_eq!(one.items.len(), 2);
        assert!(one.truncated);
        assert_eq!(
            one.items
                .iter()
                .map(|i| i.content.as_str())
                .collect::<Vec<_>>(),
            ["abc", "zz"]
        );
    }

    #[test]
    fn contracts_reject_bad_versions_bounds_and_unknown_elements() {
        let mut request = ArchitectureContextRequest {
            contract_version: "2.0".into(),
            element_ids: vec![],
            purpose: ArchitectureContextPurpose::Inspect,
            max_items: 1,
            max_bytes: 1,
        };
        assert!(matches!(
            build_architecture_context(&request, &elements(), vec![]),
            Err(ArchitectureAuthorityError::UnsupportedVersion(_))
        ));
        request.contract_version = ARCHITECTURE_CONTEXT_CONTRACT_VERSION.into();
        request.max_items = 0;
        assert!(matches!(
            build_architecture_context(&request, &elements(), vec![]),
            Err(ArchitectureAuthorityError::InvalidBound("max_items"))
        ));
        request.max_items = 1;
        assert!(matches!(
            build_architecture_context(
                &request,
                &elements(),
                vec![fragment(
                    "missing",
                    "x",
                    1,
                    ArchitectureContextSource::Graph
                )]
            ),
            Err(ArchitectureAuthorityError::UnknownElement(_))
        ));
    }

    #[test]
    fn architecture_assessment_json_shape_is_stable() {
        let value = serde_json::to_value(record("assessment:1", 7)).unwrap();
        assert_eq!(
            value["contract_version"],
            ARCHITECTURE_ASSESSMENT_CONTRACT_VERSION
        );
        assert_eq!(value["assessment_id"], "assessment:1");
        assert_eq!(value["sequence"], 7);
        assert_eq!(value["status"], "satisfied");
        assert_eq!(value["element_ids"], serde_json::json!(["a", "a"]));

        let decoded: ArchitectureAssessmentRecord = serde_json::from_value(value).unwrap();
        assert_eq!(decoded, record("assessment:1", 7));
    }

    #[test]
    fn authority_boundary_rejects_cross_domain_and_execution_fields() {
        let base = serde_json::to_value(record("assessment:boundary", 1)).unwrap();
        for forbidden in [
            serde_json::json!({"goal_refs": ["goal:1"]}),
            serde_json::json!({"predicate": "achieves"}),
            serde_json::json!({"reverse_links": ["goal:1"]}),
            serde_json::json!({"bead_closed": true}),
            serde_json::json!({"execution_id": "exec:1", "operation": "deploy"}),
            serde_json::json!({"function": "build"}),
        ] {
            let mut candidate = base.clone();
            candidate.as_object_mut().unwrap().extend(
                forbidden
                    .as_object()
                    .unwrap()
                    .iter()
                    .map(|(key, value)| (key.clone(), value.clone())),
            );
            assert!(
                serde_json::from_value::<ArchitectureAssessmentRecord>(candidate).is_err(),
                "forbidden authority field was accepted"
            );
        }
    }
}
