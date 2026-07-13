//! Transport-independent execution lineage and bounded agent-context contracts.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::ArchitectureModel;

pub const LINEAGE_CONTEXT_CONTRACT_VERSION: &str = "1.0";

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionStatus {
    Started,
    Succeeded,
    Failed,
    Cancelled,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct LineageArtifact {
    pub kind: String,
    pub identity: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
}

/// One immutable execution observation. `sequence` is supplied by the engine
/// boundary rather than wall-clock time so ordering stays reproducible.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ExecutionLineageRecord {
    pub contract_version: String,
    pub execution_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_execution_id: Option<String>,
    pub sequence: u64,
    pub operation: String,
    pub status: ExecutionStatus,
    #[serde(default)]
    pub element_ids: Vec<String>,
    #[serde(default)]
    pub inputs: Vec<LineageArtifact>,
    #[serde(default)]
    pub outputs: Vec<LineageArtifact>,
    #[serde(default)]
    pub attributes: BTreeMap<String, String>,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContextKind {
    Summary,
    Source,
    Relationship,
    Diagnostic,
    Lineage,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ContextRequest {
    pub contract_version: String,
    pub element_ids: Vec<String>,
    pub purpose: String,
    pub max_items: usize,
    pub max_bytes: usize,
}

/// An independently produced context candidate. Providers assign priority;
/// the engine applies the final deterministic ordering and bounds.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ContextFragment {
    pub element_id: String,
    pub kind: ContextKind,
    pub content: String,
    pub priority: u16,
    pub provider: String,
    #[serde(default)]
    pub attributes: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ContextBundle {
    pub contract_version: String,
    pub purpose: String,
    pub items: Vec<ContextFragment>,
    pub total_candidates: usize,
    pub used_bytes: usize,
    pub truncated: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LineageContextError {
    UnsupportedVersion(String),
    EmptyField(&'static str),
    InvalidBound(&'static str),
    UnknownElement(String),
    DuplicateExecution(String),
    UnknownParentExecution(String),
    InvalidSequence { parent: u64, child: u64 },
    Provider { provider: String, message: String },
}

impl std::fmt::Display for LineageContextError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedVersion(v) => write!(f, "unsupported lineage/context version {v:?}"),
            Self::EmptyField(field) => write!(f, "{field} must not be empty"),
            Self::InvalidBound(field) => write!(f, "{field} must be greater than zero"),
            Self::UnknownElement(id) => write!(f, "unknown architecture element {id:?}"),
            Self::DuplicateExecution(id) => write!(f, "duplicate execution {id:?}"),
            Self::UnknownParentExecution(id) => write!(f, "unknown parent execution {id:?}"),
            Self::InvalidSequence { parent, child } => {
                write!(
                    f,
                    "child sequence {child} must be greater than parent sequence {parent}"
                )
            }
            Self::Provider { provider, message } => {
                write!(f, "context provider {provider:?}: {message}")
            }
        }
    }
}

impl std::error::Error for LineageContextError {}

pub trait ArchitectureElementCatalog: Send + Sync {
    fn contains_element(&self, id: &str) -> bool;
}

impl ArchitectureElementCatalog for ArchitectureModel {
    fn contains_element(&self, id: &str) -> bool {
        self.element(id).is_some()
    }
}

/// Engine-owned lineage persistence boundary. Storage adapters may be memory,
/// JSONL, databases, or remote services without changing semantic callers.
pub trait ExecutionLineageStore: Send + Sync {
    /// Appends one execution record after validating its architectural links.
    ///
    /// # Errors
    ///
    /// Returns an error when the contract version or required fields are
    /// invalid, a referenced element or parent is unknown, the sequence does
    /// not follow its parent, or the execution identifier already exists.
    fn append(
        &mut self,
        record: ExecutionLineageRecord,
        elements: &dyn ArchitectureElementCatalog,
    ) -> Result<(), LineageContextError>;
    fn execution(&self, id: &str) -> Option<&ExecutionLineageRecord>;
    fn for_element(&self, element_id: &str) -> Vec<&ExecutionLineageRecord>;
}

#[derive(Clone, Debug, Default)]
pub struct InMemoryExecutionLineage {
    records: BTreeMap<String, ExecutionLineageRecord>,
    by_element: BTreeMap<String, BTreeSet<String>>,
}

impl ExecutionLineageStore for InMemoryExecutionLineage {
    fn append(
        &mut self,
        mut record: ExecutionLineageRecord,
        elements: &dyn ArchitectureElementCatalog,
    ) -> Result<(), LineageContextError> {
        validate_version(&record.contract_version)?;
        nonempty("execution_id", &record.execution_id)?;
        nonempty("operation", &record.operation)?;
        if self.records.contains_key(&record.execution_id) {
            return Err(LineageContextError::DuplicateExecution(record.execution_id));
        }
        record.element_ids.sort();
        record.element_ids.dedup();
        for id in &record.element_ids {
            if !elements.contains_element(id) {
                return Err(LineageContextError::UnknownElement(id.clone()));
            }
        }
        if let Some(parent_id) = &record.parent_execution_id {
            let parent = self
                .records
                .get(parent_id)
                .ok_or_else(|| LineageContextError::UnknownParentExecution(parent_id.clone()))?;
            if record.sequence <= parent.sequence {
                return Err(LineageContextError::InvalidSequence {
                    parent: parent.sequence,
                    child: record.sequence,
                });
            }
        }
        let execution_id = record.execution_id.clone();
        for element_id in &record.element_ids {
            self.by_element
                .entry(element_id.clone())
                .or_default()
                .insert(execution_id.clone());
        }
        self.records.insert(execution_id, record);
        Ok(())
    }

    fn execution(&self, id: &str) -> Option<&ExecutionLineageRecord> {
        self.records.get(id)
    }

    fn for_element(&self, element_id: &str) -> Vec<&ExecutionLineageRecord> {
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
                .then(left.execution_id.cmp(&right.execution_id))
        });
        records
    }
}

pub trait ContextProvider: Send + Sync {
    fn name(&self) -> &str;
    /// Returns candidate fragments for a bounded context request.
    ///
    /// # Errors
    ///
    /// Returns an error when the provider cannot produce valid candidates.
    fn candidates(
        &self,
        request: &ContextRequest,
    ) -> Result<Vec<ContextFragment>, LineageContextError>;
}

/// Compose provider output into one reproducibly ordered, strictly bounded
/// bundle. Oversize candidates are skipped rather than partially emitted.
///
/// # Errors
///
/// Returns an error for an unsupported contract version, invalid request
/// bounds, unknown architecture elements, or a provider failure.
pub fn build_context(
    request: &ContextRequest,
    elements: &dyn ArchitectureElementCatalog,
    providers: &[&dyn ContextProvider],
) -> Result<ContextBundle, LineageContextError> {
    validate_version(&request.contract_version)?;
    nonempty("purpose", &request.purpose)?;
    if request.max_items == 0 {
        return Err(LineageContextError::InvalidBound("max_items"));
    }
    if request.max_bytes == 0 {
        return Err(LineageContextError::InvalidBound("max_bytes"));
    }
    for id in &request.element_ids {
        if !elements.contains_element(id) {
            return Err(LineageContextError::UnknownElement(id.clone()));
        }
    }
    let mut candidates = Vec::new();
    for provider in providers {
        let provider_name = provider.name();
        nonempty("provider", provider_name)?;
        let supplied =
            provider
                .candidates(request)
                .map_err(|error| LineageContextError::Provider {
                    provider: provider_name.to_owned(),
                    message: error.to_string(),
                })?;
        for mut candidate in supplied {
            if !elements.contains_element(&candidate.element_id) {
                return Err(LineageContextError::UnknownElement(candidate.element_id));
            }
            provider_name.clone_into(&mut candidate.provider);
            candidates.push(candidate);
        }
    }
    candidates.sort_by(|left, right| {
        right
            .priority
            .cmp(&left.priority)
            .then(left.element_id.cmp(&right.element_id))
            .then(left.kind.cmp(&right.kind))
            .then(left.provider.cmp(&right.provider))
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
    Ok(ContextBundle {
        contract_version: LINEAGE_CONTEXT_CONTRACT_VERSION.to_owned(),
        purpose: request.purpose.clone(),
        truncated: items.len() < total_candidates,
        items,
        total_candidates,
        used_bytes,
    })
}

fn validate_version(version: &str) -> Result<(), LineageContextError> {
    if version == LINEAGE_CONTEXT_CONTRACT_VERSION {
        Ok(())
    } else {
        Err(LineageContextError::UnsupportedVersion(version.to_owned()))
    }
}

fn nonempty(field: &'static str, value: &str) -> Result<(), LineageContextError> {
    if value.trim().is_empty() {
        Err(LineageContextError::EmptyField(field))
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
    fn record(id: &str, sequence: u64, parent: Option<&str>) -> ExecutionLineageRecord {
        ExecutionLineageRecord {
            contract_version: LINEAGE_CONTEXT_CONTRACT_VERSION.into(),
            execution_id: id.into(),
            parent_execution_id: parent.map(str::to_owned),
            sequence,
            operation: "inspect".into(),
            status: ExecutionStatus::Succeeded,
            element_ids: vec!["a".into(), "a".into()],
            inputs: vec![],
            outputs: vec![],
            attributes: BTreeMap::new(),
        }
    }

    #[test]
    fn lineage_validates_elements_parents_and_stable_order() {
        let mut store = InMemoryExecutionLineage::default();
        let catalog = elements();
        store.append(record("root", 1, None), &catalog).unwrap();
        store
            .append(record("child-b", 3, Some("root")), &catalog)
            .unwrap();
        store
            .append(record("child-a", 2, Some("root")), &catalog)
            .unwrap();
        assert_eq!(store.execution("root").unwrap().element_ids, ["a"]);
        assert_eq!(
            store
                .for_element("a")
                .iter()
                .map(|r| r.execution_id.as_str())
                .collect::<Vec<_>>(),
            ["root", "child-a", "child-b"]
        );
        assert!(matches!(
            store.append(record("bad", 1, Some("root")), &catalog),
            Err(LineageContextError::InvalidSequence { .. })
        ));
        let mut unknown = record("unknown", 4, None);
        unknown.element_ids = vec!["missing".into()];
        assert!(matches!(
            store.append(unknown, &catalog),
            Err(LineageContextError::UnknownElement(_))
        ));
    }

    struct Provider {
        name: &'static str,
        items: Vec<ContextFragment>,
    }
    impl ContextProvider for Provider {
        fn name(&self) -> &str {
            self.name
        }
        fn candidates(
            &self,
            _: &ContextRequest,
        ) -> Result<Vec<ContextFragment>, LineageContextError> {
            Ok(self.items.clone())
        }
    }
    fn fragment(id: &str, content: &str, priority: u16) -> ContextFragment {
        ContextFragment {
            element_id: id.into(),
            kind: ContextKind::Summary,
            content: content.into(),
            priority,
            provider: String::new(),
            attributes: BTreeMap::new(),
        }
    }

    #[test]
    fn context_is_provider_order_independent_and_strictly_bounded() {
        let request = ContextRequest {
            contract_version: "1.0".into(),
            element_ids: vec!["a".into()],
            purpose: "agent".into(),
            max_items: 2,
            max_bytes: 5,
        };
        let low = Provider {
            name: "low",
            items: vec![fragment("b", "zz", 1)],
        };
        let high = Provider {
            name: "high",
            items: vec![fragment("a", "abc", 9), fragment("b", "toolong", 8)],
        };
        let one = build_context(&request, &elements(), &[&low, &high]).unwrap();
        let two = build_context(&request, &elements(), &[&high, &low]).unwrap();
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
    fn contracts_reject_bad_versions_bounds_and_provider_elements() {
        let mut request = ContextRequest {
            contract_version: "2.0".into(),
            element_ids: vec![],
            purpose: "x".into(),
            max_items: 1,
            max_bytes: 1,
        };
        assert!(matches!(
            build_context(&request, &elements(), &[]),
            Err(LineageContextError::UnsupportedVersion(_))
        ));
        request.contract_version = "1.0".into();
        request.max_items = 0;
        assert!(matches!(
            build_context(&request, &elements(), &[]),
            Err(LineageContextError::InvalidBound("max_items"))
        ));
        request.max_items = 1;
        let bad = Provider {
            name: "bad",
            items: vec![fragment("missing", "x", 1)],
        };
        assert!(matches!(
            build_context(&request, &elements(), &[&bad]),
            Err(LineageContextError::UnknownElement(_))
        ));
    }

    #[test]
    fn version_one_json_shape_is_stable() {
        let value = serde_json::to_value(record("run-1", 7, None)).unwrap();
        assert_eq!(value["contract_version"], "1.0");
        assert_eq!(value["execution_id"], "run-1");
        assert_eq!(value["sequence"], 7);
        assert_eq!(value["status"], "succeeded");
        assert_eq!(value["element_ids"], serde_json::json!(["a", "a"]));

        let decoded: ExecutionLineageRecord = serde_json::from_value(value).unwrap();
        assert_eq!(decoded, record("run-1", 7, None));
    }
}
