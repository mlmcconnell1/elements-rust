//! Deterministic, acceptance-free derivation of working intent from a scaffold.
//!
//! This is intentionally separate from `as_built_bootstrap`: derivation emits
//! editable Specification 8 working records, while bootstrap remains the
//! explicitly governed Specification 7.2 import path.

#![allow(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::too_many_lines
)]

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

use elements_schema::{
    ContentWitness, IntentScope, ObservedElementRecord, ObservedRelationshipRecord,
    SnapshotWitness, V6Identity, V6Record, V8_INTENT_ELEMENT_SCHEMA_VERSION, V8IntentElement,
    V8Selector, WorkingIntentLifecycle, v8_content_witness,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::{
    ErrorKind, MachineError,
    as_built_baseline::{AsBuiltDerivationPolicy, MAX_AS_BUILT_BASELINE_ASSERTIONS},
    change_provider::DEFAULT_V6_OBSERVATIONS,
    working_intent::WorkingIntentWorkspace,
};

pub const AS_BUILT_WORKING_DERIVATION_SCHEMA_VERSION: &str =
    "elements.as-built-working-derivation/1.0";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AsBuiltWorkingDerivationRequest {
    pub schema_version: String,
    pub derivation_id: V6Identity,
    pub policy: AsBuiltDerivationPolicy,
    #[serde(default)]
    pub include_element_kinds: Vec<V6Identity>,
    #[serde(default = "default_max_elements")]
    pub max_elements: usize,
}

fn default_max_elements() -> usize {
    MAX_AS_BUILT_BASELINE_ASSERTIONS
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AsBuiltWorkingOmission {
    pub observed_element_id: String,
    pub reason: &'static str,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AsBuiltWorkingDerivationPlan {
    pub schema_version: &'static str,
    pub record_type: &'static str,
    pub derivation_id: V6Identity,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_snapshot: Option<SnapshotWitness>,
    pub source_content_witness: ContentWitness,
    pub policy: AsBuiltDerivationPolicy,
    pub elements: Vec<V8IntentElement>,
    pub omissions: Vec<AsBuiltWorkingOmission>,
    pub reproducible: bool,
    pub plan_digest: ContentWitness,
}

/// Preview a bounded working graph from the repository's current observation
/// role. This reads only the observation artifact and never accepts intent.
pub fn plan_as_built_working_intent(
    repository_root: &Path,
    request: &AsBuiltWorkingDerivationRequest,
) -> Result<AsBuiltWorkingDerivationPlan, MachineError> {
    let path = repository_root.join(DEFAULT_V6_OBSERVATIONS);
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(error) => {
            return Err(crate::io_machine_error(
                "read as-built working observations",
                &path,
                &error,
            ));
        }
    };
    let records = std::str::from_utf8(&bytes)
        .map_err(|error| invalid(format!("observation artifact is not UTF-8: {error}")))?
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            serde_json::from_str::<V6Record>(line)
                .map_err(|error| invalid(format!("decode observation: {error}")))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let observations = records
        .iter()
        .filter_map(|record| match record {
            V6Record::ObservedElement(value) => Some(value.clone()),
            _ => None,
        })
        .collect::<Vec<_>>();
    let relationships = records
        .iter()
        .filter_map(|record| match record {
            V6Record::ObservedRelationship(value) => Some(value.clone()),
            _ => None,
        })
        .collect::<Vec<_>>();
    plan_from_observations(&observations, &relationships, request)
}

/// Pure derivation entry point for providers that already hold observations.
pub fn plan_from_observations(
    observations: &[ObservedElementRecord],
    relationships: &[ObservedRelationshipRecord],
    request: &AsBuiltWorkingDerivationRequest,
) -> Result<AsBuiltWorkingDerivationPlan, MachineError> {
    if request.schema_version != AS_BUILT_WORKING_DERIVATION_SCHEMA_VERSION {
        return Err(invalid("unsupported as-built working derivation schema"));
    }
    if request.max_elements == 0 || request.max_elements > elements_schema::MAX_V8_ELEMENTS {
        return Err(invalid(
            "as-built working derivation max_elements is outside bounds",
        ));
    }
    let mut sorted = observations.to_vec();
    sorted.sort_by(|left, right| left.id.cmp(&right.id));
    let source_snapshot = sorted.first().map(|element| element.snapshot.clone());
    let reproducible = source_snapshot.is_some()
        && sorted
            .iter()
            .all(|element| Some(&element.snapshot) == source_snapshot.as_ref());
    let selected_ids = sorted
        .iter()
        .filter(|element| selected(element, request))
        .map(|element| element.id.clone())
        .collect::<BTreeSet<_>>();
    let mut omissions = sorted
        .iter()
        .filter(|element| !selected_ids.contains(&element.id))
        .map(|element| AsBuiltWorkingOmission {
            observed_element_id: element.id.to_string(),
            reason: if !request.include_element_kinds.is_empty()
                && !request
                    .include_element_kinds
                    .contains(&element.element_kind)
            {
                "excluded_by_kind"
            } else {
                "excluded_by_scope"
            },
        })
        .collect::<Vec<_>>();
    omissions.sort_by(|left, right| left.observed_element_id.cmp(&right.observed_element_id));
    if selected_ids.len() > request.max_elements {
        return Err(invalid("as-built working derivation exceeds max_elements")
            .with_detail("selected", selected_ids.len().to_string()));
    }
    let mut parent_by_child = BTreeMap::new();
    for relationship in relationships.iter().filter(|relationship| {
        relationship.relationship_type_id.as_str() == "elements.core/source_contains"
            || relationship.relationship_type_id.as_str() == "elements.core/lexically_declares"
    }) {
        if selected_ids.contains(&relationship.source_element_id)
            && selected_ids.contains(&relationship.target_element_id)
        {
            parent_by_child.insert(
                relationship.target_element_id.clone(),
                relationship.source_element_id.clone(),
            );
        }
    }
    let by_id = sorted
        .iter()
        .map(|element| (element.id.clone(), element))
        .collect::<BTreeMap<_, _>>();
    let mut elements = Vec::new();
    for id in &selected_ids {
        let observed = by_id.get(id).expect("selected observation exists");
        let current_intent_id = intent_id(observed);
        let parent_id = parent_by_child
            .get(id)
            .and_then(|parent| by_id.get(parent))
            .map(|parent| intent_id(parent));
        let path = observed.semantic_locator.as_ref().and_then(|locator| {
            (!locator.repo_relative_path.is_empty()).then(|| {
                V6Identity::new(locator.repo_relative_path.clone()).expect("locator path identity")
            })
        });
        let language = observed.semantic_locator.as_ref().and_then(|locator| {
            (!locator.language.is_empty()).then(|| {
                V6Identity::new(locator.language.clone()).expect("locator language identity")
            })
        });
        let mut extensions = BTreeMap::new();
        extensions.insert("origin".into(), json!("as_built"));
        extensions.insert("source_observed_element_id".into(), json!(observed.id));
        extensions.insert(
            "source_observed_revision_id".into(),
            json!(observed.revision_id),
        );
        extensions.insert(
            "source_observed_content_witness".into(),
            json!(observed.content_witness),
        );
        extensions.insert(
            "derivation_policy_id".into(),
            json!(request.policy.policy_id),
        );
        extensions.insert(
            "derivation_policy_version".into(),
            json!(request.policy.policy_version),
        );
        if let Some(snapshot) = &source_snapshot {
            extensions.insert(
                "source_snapshot".into(),
                serde_json::to_value(snapshot).expect("snapshot serializes"),
            );
        }
        let content = json!({
            "origin": "as_built",
            "observed_element_id": observed.id,
            "observed_content_witness": observed.content_witness,
        });
        let mut element = V8IntentElement {
            schema_version: V8_INTENT_ELEMENT_SCHEMA_VERSION.into(),
            record_type: "intent_element".into(),
            intent_element_id: current_intent_id.clone(),
            revision_id: V6Identity::new(format!(
                "{current_intent_id}:working:{}",
                observed.revision_id
            ))
            .map_err(|error| invalid(error.to_string()))?,
            content_witness: None,
            lifecycle: WorkingIntentLifecycle::Working,
            project_id: Some(observed.applicability.project_id.clone()),
            parent_id,
            explicit_root: observed.element_kind.as_str() == "codebase",
            kind: observed.element_kind.clone(),
            name: observed.name.clone(),
            repo_relative_path: path.clone(),
            language: language.clone(),
            selector: Some(V8Selector {
                element_kinds: vec![observed.element_kind.clone()],
                path_patterns: path.into_iter().collect(),
                languages: language.into_iter().collect(),
                tags: Vec::new(),
            }),
            scope: IntentScope {
                project_id: Some(observed.applicability.project_id.clone()),
                ..IntentScope::default()
            },
            tombstone: false,
            content,
            recorded_at: observed.recorded_at.to_string(),
            extensions,
        };
        element.content_witness = v8_content_witness(&(
            &element.intent_element_id,
            &element.revision_id,
            &element.content,
        ));
        elements.push(element);
    }
    elements.sort_by(|left, right| left.intent_element_id.cmp(&right.intent_element_id));
    let source_content_witness = content_witness(&(sorted, relationships));
    let mut plan = AsBuiltWorkingDerivationPlan {
        schema_version: AS_BUILT_WORKING_DERIVATION_SCHEMA_VERSION,
        record_type: "as_built_working_derivation",
        derivation_id: request.derivation_id.clone(),
        source_snapshot,
        source_content_witness,
        policy: request.policy.clone(),
        elements,
        omissions,
        reproducible,
        plan_digest: zero_witness(),
    };
    plan.plan_digest = content_witness(&plan_without_digest(&plan));
    Ok(plan)
}

/// Explicitly place a derived plan into operational working state.
pub fn save_as_built_working_intent(
    repository_root: &Path,
    plan: &AsBuiltWorkingDerivationPlan,
) -> Result<crate::working_intent::WorkingIntentSnapshot, MachineError> {
    let mut workspace = WorkingIntentWorkspace::load(repository_root)?;
    workspace.replace_all(plan.elements.clone())
}

fn selected(element: &ObservedElementRecord, request: &AsBuiltWorkingDerivationRequest) -> bool {
    if !request.include_element_kinds.is_empty()
        && !request
            .include_element_kinds
            .contains(&element.element_kind)
        && element.element_kind.as_str() != "codebase"
    {
        return false;
    }
    if request.policy.source_scope.path_patterns.is_empty() {
        return true;
    }
    let mut paths = element
        .semantic_locator
        .iter()
        .map(|locator| locator.repo_relative_path.as_str())
        .chain(
            element
                .source_fragments
                .iter()
                .map(|fragment| fragment.repo_relative_path.as_str()),
        );
    paths.any(|path| {
        request
            .policy
            .source_scope
            .path_patterns
            .iter()
            .any(|pattern| {
                glob::Pattern::new(pattern.as_str()).is_ok_and(|pattern| pattern.matches(path))
            })
    }) || element.element_kind.as_str() == "codebase"
}

fn intent_id(element: &ObservedElementRecord) -> V6Identity {
    V6Identity::new(format!("intent:as-built:{}", element.id))
        .expect("observed identity produces valid intent identity")
}

fn content_witness<T: Serialize>(value: &T) -> ContentWitness {
    let bytes = serde_json::to_vec(value).expect("derivation content serializes");
    let mut digest = Sha256::new();
    digest.update(b"elements.specification-8.as-built-working/1\0");
    digest.update(bytes);
    ContentWitness::new(format!("sha256:{:x}", digest.finalize())).expect("derivation witness")
}

fn plan_without_digest(plan: &AsBuiltWorkingDerivationPlan) -> AsBuiltWorkingDerivationPlan {
    let mut copy = plan.clone();
    copy.plan_digest = zero_witness();
    copy
}

fn zero_witness() -> ContentWitness {
    ContentWitness::new(format!("sha256:{}", "0".repeat(64))).expect("zero witness")
}
fn invalid(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::InvalidInput, message.into(), false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tempfile::tempdir;

    fn request() -> AsBuiltWorkingDerivationRequest {
        serde_json::from_value(json!({
            "schema_version": "elements.as-built-working-derivation/1.0",
            "derivation_id": "derivation:test",
            "policy": {
                "policy_id": "policy:as-built",
                "policy_version": "policy:as-built:1",
                "source_scope": {
                    "scope_id": "scope:source",
                    "production_sources": "include",
                    "tests": "exclude",
                    "generated_code": "exclude",
                    "third_party_code": "exclude",
                    "unsupported_languages": "omit"
                }
            }
        }))
        .unwrap()
    }

    fn observation() -> ObservedElementRecord {
        serde_json::from_value(json!({
            "schema_version": "elements.graph/2.0",
            "record_type": "observed_element",
            "id": "observed:codebase",
            "revision_id": "observed-revision:codebase:1",
            "element_kind": "codebase",
            "name": "repository",
            "content_witness": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "snapshot": {
                "snapshot_id": "snapshot:test",
                "content_witness": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                "observed_at": "2026-08-18T00:00:00Z",
                "provider_id": "provider:test"
            },
            "applicability": {"project_id": "project:test"},
            "provenance": {"kind": "observed", "actor": "provider:test"},
            "recorded_at": "2026-08-18T00:00:00Z"
        }))
        .unwrap()
    }

    #[test]
    fn derivation_is_deterministic_and_only_explicit_save_writes_working_state() {
        let root = tempdir().unwrap();
        let request = request();
        let first = plan_from_observations(&[observation()], &[], &request).unwrap();
        let second = plan_from_observations(&[observation()], &[], &request).unwrap();
        assert_eq!(first, second);
        assert!(first.reproducible);
        assert_eq!(first.elements[0].lifecycle, WorkingIntentLifecycle::Working);
        assert_eq!(first.elements[0].extensions["origin"], json!("as_built"));
        assert!(!root.path().join(".elements/elements.v6.jsonl").exists());
        save_as_built_working_intent(root.path(), &first).unwrap();
        assert!(
            root.path()
                .join(crate::working_intent::DEFAULT_WORKING_INTENT_STORE)
                .exists()
        );
        assert!(!root.path().join(".elements/elements.v6.jsonl").exists());
    }
}
