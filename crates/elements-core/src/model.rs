//! Owned, normalized CCSM records and deterministic query indexes.

use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    fmt,
};

use elements_schema::{
    Containment, Dependency, Element, ElementKind, Model, Record, SemanticLocator,
};

/// A lookup that could not select exactly one element.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LookupError {
    NotFound {
        lookup: &'static str,
        value: String,
    },
    Ambiguous {
        lookup: &'static str,
        value: String,
        candidates: Vec<String>,
    },
}

impl fmt::Display for LookupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound { lookup, value } => write!(f, "no element matches {lookup} {value:?}"),
            Self::Ambiguous {
                lookup,
                value,
                candidates,
            } => write!(
                f,
                "{lookup} {value:?} is ambiguous; candidates: {}",
                candidates.join(", ")
            ),
        }
    }
}

impl Error for LookupError {}

/// Failures that prevent a record stream from becoming a trustworthy model.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ModelBuildError {
    EmptyId {
        record_type: String,
    },
    DuplicateId {
        id: String,
    },
    MultipleModels,
    MultiplePrimaryParents {
        child: String,
        containments: Vec<String>,
    },
}

impl fmt::Display for ModelBuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyId { record_type } => write!(f, "{record_type} record has an empty id"),
            Self::DuplicateId { id } => write!(f, "duplicate CCSM id {id:?}"),
            Self::MultipleModels => f.write_str("record stream contains more than one model"),
            Self::MultiplePrimaryParents {
                child,
                containments,
            } => write!(
                f,
                "element {child:?} has multiple primary containments: {}",
                containments.join(", ")
            ),
        }
    }
}

impl Error for ModelBuildError {}

/// Canonical string form used for exact semantic-locator lookup.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct SemanticLocatorKey(String);

impl SemanticLocatorKey {
    #[must_use]
    pub fn new(locator: &SemanticLocator) -> Self {
        // Length prefixes make the key collision-free even when fields contain separators.
        let fields = [
            &locator.kind,
            &locator.language,
            &locator.package_path,
            &locator.qualified_name,
            &locator.receiver_type,
            &locator.repo_relative_path,
            &locator.target_kind,
            &locator.target_name,
            &locator.module_path,
            &locator.fingerprint,
        ];
        let mut key = String::new();
        for field in fields {
            use std::fmt::Write as _;
            let _ = write!(key, "{}:{field}", field.len());
        }
        Self(key)
    }
}

/// The authoritative, owned R0 read model.
#[derive(Clone, Debug, Default)]
pub struct ArchitectureModel {
    records: BTreeMap<String, Record>,
    model: Option<Model>,
    elements: BTreeMap<String, Element>,
    containments: BTreeMap<String, Containment>,
    dependencies: BTreeMap<String, Dependency>,
    by_kind: BTreeMap<ElementKind, Vec<String>>,
    by_path: BTreeMap<String, Vec<String>>,
    by_locator: BTreeMap<SemanticLocatorKey, Vec<String>>,
    containments_by_child: BTreeMap<String, Vec<String>>,
    containments_by_parent: BTreeMap<String, Vec<String>>,
    primary_by_child: BTreeMap<String, String>,
    dependencies_by_source: BTreeMap<String, Vec<String>>,
    dependencies_by_target: BTreeMap<String, Vec<String>>,
}

impl ArchitectureModel {
    /// Builds indexes from typed records. All query lists are ordered by record ID.
    ///
    /// # Errors
    ///
    /// Returns an error for empty or duplicate global IDs, multiple model records,
    /// or multiple primary containments for one child.
    pub fn from_records(
        records: impl IntoIterator<Item = Record>,
    ) -> Result<Self, ModelBuildError> {
        let mut result = Self::default();
        let mut ids = BTreeSet::<String>::new();
        for record in records {
            let (id, record_type) = record_identity(&record);
            if id.is_empty() {
                return Err(ModelBuildError::EmptyId { record_type });
            }
            if !ids.insert(id.clone()) {
                return Err(ModelBuildError::DuplicateId { id });
            }
            result.records.insert(id.clone(), record.clone());
            match record {
                Record::Model(value) => {
                    if result.model.replace(value).is_some() {
                        return Err(ModelBuildError::MultipleModels);
                    }
                }
                Record::Element(value) => {
                    result.elements.insert(id, *value);
                }
                Record::Containment(value) => {
                    result.containments.insert(id, value);
                }
                Record::Dependency(value) => {
                    result.dependencies.insert(id, value);
                }
                _ => {} // Preserved in `records`; specialized indexes are added as queries need them.
            }
        }
        result.rebuild_indexes()?;
        Ok(result)
    }

    fn rebuild_indexes(&mut self) -> Result<(), ModelBuildError> {
        for (id, element) in &self.elements {
            self.by_kind
                .entry(element.kind)
                .or_default()
                .push(id.clone());
            if let Some(locator) = &element.semantic_locator {
                self.by_locator
                    .entry(SemanticLocatorKey::new(locator))
                    .or_default()
                    .push(id.clone());
                for path in [&locator.repo_relative_path, &locator.package_path] {
                    if !path.is_empty() {
                        self.by_path
                            .entry(path.clone())
                            .or_default()
                            .push(id.clone());
                    }
                }
            }
        }
        for (id, containment) in &self.containments {
            self.containments_by_child
                .entry(containment.child.clone())
                .or_default()
                .push(id.clone());
            self.containments_by_parent
                .entry(containment.parent.clone())
                .or_default()
                .push(id.clone());
            if containment.is_primary
                && let Some(previous) = self
                    .primary_by_child
                    .insert(containment.child.clone(), id.clone())
            {
                return Err(ModelBuildError::MultiplePrimaryParents {
                    child: containment.child.clone(),
                    containments: vec![previous, id.clone()],
                });
            }
        }
        for (id, dependency) in &self.dependencies {
            self.dependencies_by_source
                .entry(dependency.source.clone())
                .or_default()
                .push(id.clone());
            self.dependencies_by_target
                .entry(dependency.target.clone())
                .or_default()
                .push(id.clone());
        }
        Ok(())
    }

    #[must_use]
    pub fn record(&self, id: &str) -> Option<&Record> {
        self.records.get(id)
    }
    #[must_use]
    pub fn records(&self) -> impl ExactSizeIterator<Item = &Record> {
        self.records.values()
    }
    #[must_use]
    pub fn model(&self) -> Option<&Model> {
        self.model.as_ref()
    }
    #[must_use]
    pub fn element(&self, id: &str) -> Option<&Element> {
        self.elements.get(id)
    }
    #[must_use]
    pub fn containment(&self, id: &str) -> Option<&Containment> {
        self.containments.get(id)
    }
    #[must_use]
    pub fn dependency(&self, id: &str) -> Option<&Dependency> {
        self.dependencies.get(id)
    }
    /// Returns an element by ID.
    ///
    /// # Errors
    /// Returns [`LookupError::NotFound`] when the ID is unknown.
    pub fn require_element(&self, id: &str) -> Result<&Element, LookupError> {
        self.element(id).ok_or_else(|| LookupError::NotFound {
            lookup: "id",
            value: id.into(),
        })
    }
    /// Resolves either an exact repository-relative or package path.
    ///
    /// # Errors
    /// Returns a typed missing or ambiguity error unless exactly one element matches.
    pub fn element_by_path(&self, path: &str) -> Result<&Element, LookupError> {
        self.unique_element("path", path, self.by_path.get(path))
    }
    /// Resolves an exact semantic locator.
    ///
    /// # Errors
    /// Returns a typed missing or ambiguity error unless exactly one element matches.
    pub fn element_by_locator(&self, locator: &SemanticLocator) -> Result<&Element, LookupError> {
        let key = SemanticLocatorKey::new(locator);
        self.unique_element("semantic locator", &key.0, self.by_locator.get(&key))
    }
    /// Returns every element matching an exact semantic locator in stable ID order.
    ///
    /// Unlike [`Self::element_by_locator`], this query preserves duplicate
    /// candidates so intent reconciliation can report an ambiguous declaration
    /// without discarding its observed evidence.
    #[must_use]
    pub fn elements_by_locator(&self, locator: &SemanticLocator) -> Vec<&Element> {
        let key = SemanticLocatorKey::new(locator);
        self.element_refs(self.by_locator.get(&key))
    }
    fn unique_element(
        &self,
        lookup: &'static str,
        value: &str,
        ids: Option<&Vec<String>>,
    ) -> Result<&Element, LookupError> {
        match ids.map(Vec::as_slice).unwrap_or_default() {
            [] => Err(LookupError::NotFound {
                lookup,
                value: value.into(),
            }),
            [id] => Ok(&self.elements[id]),
            candidates => Err(LookupError::Ambiguous {
                lookup,
                value: value.into(),
                candidates: candidates.to_vec(),
            }),
        }
    }
    #[must_use]
    pub fn elements(&self) -> impl ExactSizeIterator<Item = &Element> {
        self.elements.values()
    }
    #[must_use]
    pub fn element_ids(&self) -> impl ExactSizeIterator<Item = &str> {
        self.elements.keys().map(String::as_str)
    }
    #[must_use]
    pub fn elements_by_kind(&self, kind: ElementKind) -> Vec<&Element> {
        self.element_refs(self.by_kind.get(&kind))
    }
    #[must_use]
    pub fn containments_of_child(&self, child: &str) -> Vec<&Containment> {
        self.containment_refs(self.containments_by_child.get(child))
    }
    #[must_use]
    pub fn children_of_parent(&self, parent: &str) -> Vec<&Containment> {
        self.containment_refs(self.containments_by_parent.get(parent))
    }
    #[must_use]
    pub fn primary_parent(&self, child: &str) -> Option<&Containment> {
        self.primary_by_child
            .get(child)
            .and_then(|id| self.containments.get(id))
    }
    /// Parents used by presentation: primary first, followed by all additional parents.
    #[must_use]
    pub fn presentation_parents(&self, child: &str) -> Vec<&Containment> {
        let primary = self.primary_by_child.get(child);
        let mut ids = self
            .containments_by_child
            .get(child)
            .cloned()
            .unwrap_or_default();
        if let Some(primary) = primary {
            ids.retain(|id| id != primary);
            ids.insert(0, primary.clone());
        }
        ids.iter()
            .filter_map(|id| self.containments.get(id))
            .collect()
    }
    #[must_use]
    pub fn dependencies_from(&self, source: &str) -> Vec<&Dependency> {
        self.dependency_refs(self.dependencies_by_source.get(source))
    }
    #[must_use]
    pub fn dependencies_to(&self, target: &str) -> Vec<&Dependency> {
        self.dependency_refs(self.dependencies_by_target.get(target))
    }

    /// Iterate all canonical dependency records in stable ID order.
    pub fn dependencies(&self) -> impl Iterator<Item = &Dependency> {
        self.dependencies.values()
    }
    fn element_refs(&self, ids: Option<&Vec<String>>) -> Vec<&Element> {
        ids.into_iter()
            .flatten()
            .filter_map(|id| self.elements.get(id))
            .collect()
    }
    fn containment_refs(&self, ids: Option<&Vec<String>>) -> Vec<&Containment> {
        ids.into_iter()
            .flatten()
            .filter_map(|id| self.containments.get(id))
            .collect()
    }
    fn dependency_refs(&self, ids: Option<&Vec<String>>) -> Vec<&Dependency> {
        ids.into_iter()
            .flatten()
            .filter_map(|id| self.dependencies.get(id))
            .collect()
    }
}

fn record_identity(record: &Record) -> (String, String) {
    macro_rules! common {
        ($record:expr) => {
            (
                $record.common.id.clone(),
                format!("{:?}", $record.common.record_type),
            )
        };
    }
    match record {
        Record::Model(r) => common!(r),
        Record::Element(r) => common!(r),
        Record::Containment(r) => common!(r),
        Record::Visibility(r) => common!(r),
        Record::InterfaceSurface(r) => common!(r),
        Record::Dependency(r) => common!(r),
        Record::Policy(r) => common!(r),
        Record::RoleDefinition(r) => common!(r),
        Record::RoleAssignment(r) => common!(r),
        Record::ProfileDefinition(r) => common!(r),
        Record::ProfileApplication(r) => common!(r),
        Record::LanguageMapping(r) => common!(r),
        Record::FactState(r) => common!(r),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use elements_schema::DependencyKind;

    fn record(json: &str) -> Record {
        serde_json::from_str(json).unwrap()
    }
    fn id<'a>(record: &'a &Element) -> &'a str {
        &record.common.id
    }
    fn containment_id<'a>(record: &'a &Containment) -> &'a str {
        &record.common.id
    }
    fn dependency_id<'a>(record: &'a &Dependency) -> &'a str {
        &record.common.id
    }

    #[test]
    fn builds_deterministic_element_and_kind_indexes() {
        let model = ArchitectureModel::from_records([
            record(r#"{"record_type":"element","id":"z","kind":"file","semantic_locator":{"kind":"file","language":"go","repo_relative_path":"z.go"}}"#),
            record(r#"{"record_type":"element","id":"a","kind":"file","semantic_locator":{"kind":"file","language":"go","repo_relative_path":"a.go"}}"#),
            record(r#"{"record_type":"element","id":"pkg","kind":"package","semantic_locator":{"kind":"package","language":"go","package_path":"pkg"}}"#),
        ]).unwrap();

        assert_eq!(model.element_ids().collect::<Vec<_>>(), ["a", "pkg", "z"]);
        assert_eq!(
            model
                .elements_by_kind(ElementKind::File)
                .iter()
                .map(id)
                .collect::<Vec<_>>(),
            ["a", "z"]
        );
        assert_eq!(model.element_by_path("a.go").unwrap().common.id, "a");
        assert_eq!(model.element_by_path("pkg").unwrap().common.id, "pkg");
    }

    #[test]
    fn preserves_records_without_specialized_r0_indexes() {
        let model = ArchitectureModel::from_records([record(
            r#"{"record_type":"policy","id":"policy:one","rule":"deny"}"#,
        )])
        .unwrap();

        assert_eq!(model.records().count(), 1);
        assert!(matches!(
            model.record("policy:one"),
            Some(Record::Policy(_))
        ));
    }

    #[test]
    fn path_and_semantic_locator_ambiguity_is_typed_and_deterministic() {
        let records = ["b", "a"].map(|id| record(&format!(
            r#"{{"record_type":"element","id":"{id}","kind":"file","semantic_locator":{{"kind":"file","language":"go","repo_relative_path":"same.go"}}}}"#
        )));
        let model = ArchitectureModel::from_records(records).unwrap();
        let locator = model
            .element("a")
            .unwrap()
            .semantic_locator
            .as_ref()
            .unwrap();

        assert_eq!(
            model.element_by_path("missing"),
            Err(LookupError::NotFound {
                lookup: "path",
                value: "missing".into()
            })
        );
        assert!(
            matches!(model.element_by_path("same.go"), Err(LookupError::Ambiguous { candidates, .. }) if candidates == ["a", "b"])
        );
        assert!(
            matches!(model.element_by_locator(locator), Err(LookupError::Ambiguous { candidates, .. }) if candidates == ["a", "b"])
        );
    }

    #[test]
    fn indexes_multi_parent_containment_with_primary_first_for_presentation() {
        let model = ArchitectureModel::from_records([
            record(r#"{"record_type":"element","id":"file","kind":"file"}"#),
            record(r#"{"record_type":"element","id":"physical","kind":"package"}"#),
            record(r#"{"record_type":"element","id":"module","kind":"module"}"#),
            record(r#"{"record_type":"containment","id":"z-secondary","parent":"module","child":"file","containment_type":"module_file"}"#),
            record(r#"{"record_type":"containment","id":"a-primary","parent":"physical","child":"file","containment_type":"file","is_primary":true}"#),
        ]).unwrap();

        assert_eq!(model.primary_parent("file").unwrap().parent, "physical");
        assert_eq!(
            model
                .containments_of_child("file")
                .iter()
                .map(containment_id)
                .collect::<Vec<_>>(),
            ["a-primary", "z-secondary"]
        );
        assert_eq!(
            model
                .presentation_parents("file")
                .iter()
                .map(containment_id)
                .collect::<Vec<_>>(),
            ["a-primary", "z-secondary"]
        );
        assert_eq!(model.children_of_parent("module")[0].child, "file");
    }

    #[test]
    fn indexes_forward_and_reverse_dependencies_by_id() {
        let model = ArchitectureModel::from_records([
            record(r#"{"record_type":"dependency","id":"z","source":"a","target":"b","kind":"call"}"#),
            record(r#"{"record_type":"dependency","id":"a","source":"a","target":"c","kind":"import"}"#),
        ]).unwrap();
        assert_eq!(
            model
                .dependencies_from("a")
                .iter()
                .map(dependency_id)
                .collect::<Vec<_>>(),
            ["a", "z"]
        );
        assert_eq!(model.dependencies_to("b")[0].kind, DependencyKind::Call);
        assert!(model.dependencies_to("missing").is_empty());
    }

    #[test]
    fn rejects_global_duplicate_ids_and_multiple_primary_parents() {
        let duplicate = ArchitectureModel::from_records([
            record(r#"{"record_type":"element","id":"same","kind":"file"}"#),
            record(
                r#"{"record_type":"dependency","id":"same","source":"a","target":"b","kind":"import"}"#,
            ),
        ]);
        assert_eq!(
            duplicate.unwrap_err(),
            ModelBuildError::DuplicateId { id: "same".into() }
        );

        let multiple = ArchitectureModel::from_records([
            record(
                r#"{"record_type":"containment","id":"b","parent":"p2","child":"c","is_primary":true}"#,
            ),
            record(
                r#"{"record_type":"containment","id":"a","parent":"p1","child":"c","is_primary":true}"#,
            ),
        ]);
        assert_eq!(
            multiple.unwrap_err(),
            ModelBuildError::MultiplePrimaryParents {
                child: "c".into(),
                containments: vec!["a".into(), "b".into()],
            }
        );
    }

    #[test]
    fn exact_locator_key_does_not_confuse_field_boundaries() {
        let left = SemanticLocator {
            kind: "ab".into(),
            language: "c".into(),
            ..SemanticLocator::default()
        };
        let right = SemanticLocator {
            kind: "a".into(),
            language: "bc".into(),
            ..SemanticLocator::default()
        };
        assert_ne!(
            SemanticLocatorKey::new(&left),
            SemanticLocatorKey::new(&right)
        );
    }
}
